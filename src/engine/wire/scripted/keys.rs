//! What a scripted server needs to sign and encrypt: the keys of a session
//! whose user has an empty password.

use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use smb2::crypto::encryption::{Cipher, decrypt_message, encrypt_message};
use smb2::crypto::kdf::{DerivedKeys, PreauthHasher, derive_session_keys};
use smb2::crypto::signing::{SigningAlgorithm, algorithm_for_dialect, sign_message};
use smb2::msg::negotiate::{
    CIPHER_AES_128_CCM, CIPHER_AES_128_GCM, CIPHER_AES_256_CCM, CIPHER_AES_256_GCM,
};
use smb2::types::{Dialect, MessageId};

use super::SESSION;

/// How long the header of an encrypted message is.
const TRANSFORM: usize = 52;
/// Where a message's flags are, and the one that says it is signed.
const FLAGS: std::ops::Range<usize> = 16..20;
const SIGNED: u32 = 8;
const SIGNATURE: std::ops::Range<usize> = 48..64;
/// Where a request says how far on the next one of its message is, and its id.
const NEXT: usize = 20;
const ID: std::ops::Range<usize> = 24..32;
/// The hash an empty password is kept as.
const NO_PASSWORD: [u8; 16] = [
    0x31, 0xD6, 0xCF, 0xE0, 0xD1, 0x6A, 0xE9, 0x31, 0xB7, 0x3C, 0x59, 0xD7, 0xE0, 0xC0, 0x89, 0xC0,
];

#[derive(Default)]
pub(super) struct Keys {
    /// Of every message up to the last request to sign in.
    transcript: PreauthHasher,
    agreed: Option<(Dialect, SigningAlgorithm, Option<Cipher>)>,
    derived: Option<DerivedKeys>,
    heard_encrypted: bool,
    in_the_clear: bool,
    nonce: u64,
}

impl Keys {
    pub(super) fn agree(&mut self, dialect: Dialect, signing: Option<u16>, cipher: Option<u16>) {
        let signing = signing.and_then(SigningAlgorithm::from_id);
        let signing = algorithm_for_dialect(dialect, signing);
        let cipher = cipher.map(|cipher| match cipher {
            _ if dialect != Dialect::Smb3_1_1 => Cipher::Aes128Ccm,
            CIPHER_AES_128_CCM => Cipher::Aes128Ccm,
            CIPHER_AES_128_GCM => Cipher::Aes128Gcm,
            CIPHER_AES_256_CCM => Cipher::Aes256Ccm,
            CIPHER_AES_256_GCM => Cipher::Aes256Gcm,
            other => panic!("no cipher {other}"),
        });
        self.agreed = Some((dialect, signing, cipher));
    }

    /// From the last request to sign in.
    pub(super) fn derive(&mut self, user: &str, request: &[u8]) {
        let (dialect, _, cipher) = self.agreed.expect("a dialect");
        let field = |at: usize| usize::from(u16::from_le_bytes([request[at], request[at + 1]]));
        // Where the answer to the challenge is, and the first 16 bytes of it.
        let answer = field(24);
        let proof = &request[answer..answer + 16];
        let name: Vec<u8> = user
            .to_uppercase()
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let key = hmac_md5(&hmac_md5(&NO_PASSWORD, &name), proof);
        let transcript = (dialect == Dialect::Smb3_1_1).then(|| self.transcript.value());
        self.derived = Some(derive_session_keys(&key, dialect, transcript, cipher));
    }

    /// Whether the client asks for the negotiation to be proven once it has a
    /// share.
    pub(super) fn proves_the_dialect(&self) -> bool {
        let before_3_1_1 = self
            .agreed
            .is_some_and(|(dialect, ..)| dialect != Dialect::Smb3_1_1);
        before_3_1_1 && self.derived.is_some()
    }

    pub(super) fn heard_encrypted(&self) -> bool {
        self.heard_encrypted
    }

    pub(super) fn stop_encrypting(&mut self) {
        self.in_the_clear = true;
    }

    /// A message as it was before it was encrypted.
    pub(super) fn open(&mut self, message: Vec<u8>) -> Vec<u8> {
        self.heard_encrypted = message.starts_with(b"\xFDSMB");
        if self.heard_encrypted {
            let (_, _, cipher) = self.agreed.expect("a dialect");
            let keys = self.derived.as_ref().expect("a key");
            let (header, body) = message.split_at(TRANSFORM);
            let cipher = cipher.expect("a cipher");
            return decrypt_message(header, body, &keys.encryption_key, cipher)
                .expect("a message under the session's key");
        }
        match &self.derived {
            None => self.transcript.update(&message),
            Some(keys) => {
                let (_, signing, _) = self.agreed.expect("a dialect");
                assert_signed(&message, keys, signing);
            }
        }
        message
    }

    /// A message as it goes out: the way the last request came in.
    pub(super) fn seal(&mut self, mut message: Vec<u8>, id: MessageId) -> Vec<u8> {
        let Some(keys) = &self.derived else {
            self.transcript.update(&message);
            return message;
        };
        let (_, signing, cipher) = self.agreed.expect("a dialect");
        if self.heard_encrypted && !self.in_the_clear {
            self.nonce += 1;
            let mut nonce = [0; 16];
            nonce[..8].copy_from_slice(&self.nonce.to_le_bytes());
            let cipher = cipher.expect("a cipher");
            let (mut sealed, body) =
                encrypt_message(&message, &keys.decryption_key, cipher, &nonce, SESSION.0)
                    .expect("a message to encrypt");
            sealed.extend_from_slice(&body);
            return sealed;
        }
        let flags = u32::from_le_bytes(message[FLAGS].try_into().unwrap()) | SIGNED;
        message[FLAGS].copy_from_slice(&flags.to_le_bytes());
        match signing {
            SigningAlgorithm::HmacSha256 | SigningAlgorithm::AesCmac => {
                sign_message(&mut message, &keys.signing_key, signing, id.0, false).expect("a key");
            }
            // The one that is not the same from either side.
            SigningAlgorithm::AesGmac => {
                message[SIGNATURE].fill(0);
                let signature = gmac_as_server(&keys.signing_key, id.0, &message);
                message[SIGNATURE].copy_from_slice(&signature);
            }
        }
        message
    }
}

/// Checks the client's signature on each request of a message in the clear.
fn assert_signed(message: &[u8], keys: &DerivedKeys, signing: SigningAlgorithm) {
    let mut rest = message;
    loop {
        let number = |at: usize| u32::from_le_bytes(rest[at..at + 4].try_into().unwrap());
        assert_ne!(number(FLAGS.start) & SIGNED, 0, "a request is not signed");
        let next = number(NEXT) as usize;
        let id = u64::from_le_bytes(rest[ID].try_into().unwrap());
        let (request, after) = rest.split_at(if next == 0 { rest.len() } else { next });
        let mut again = request.to_vec();
        sign_message(&mut again, &keys.signing_key, signing, id, false).expect("a key");
        assert!(again == request, "a request does not match its signature");
        if next == 0 {
            return;
        }
        rest = after;
    }
}

fn gmac_as_server(key: &[u8], id: u64, message: &[u8]) -> [u8; 16] {
    let mut nonce = [0; 12];
    nonce[..8].copy_from_slice(&id.to_le_bytes());
    nonce[8] = 1;
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key).expect("a key"));
    let nonce = Nonce::assume_unique_for_key(nonce);
    let tag = key
        .seal_in_place_separate_tag(nonce, Aad::from(message), &mut [])
        .expect("a signature");
    tag.as_ref().try_into().expect("16 bytes")
}

fn hmac_md5(key: &[u8; 16], message: &[u8]) -> [u8; 16] {
    let block = |with: u8| {
        let mut block = [with; 64];
        for (byte, key) in block.iter_mut().zip(key) {
            *byte ^= key;
        }
        block
    };
    let inner = md5(&[&block(0x36), message].concat());
    md5(&[&block(0x5C)[..], &inner].concat())
}

fn md5(message: &[u8]) -> [u8; 16] {
    const TURNS: [[u32; 4]; 4] = [
        [7, 12, 17, 22],
        [5, 9, 14, 20],
        [4, 11, 16, 23],
        [6, 10, 15, 21],
    ];
    let mut padded = message.to_vec();
    padded.push(0x80);
    padded.resize(padded.len().next_multiple_of(64), 0);
    if padded.len() - message.len() < 9 {
        padded.resize(padded.len() + 64, 0);
    }
    let end = padded.len() - 8;
    padded[end..].copy_from_slice(&(message.len() as u64 * 8).to_le_bytes());

    let mut state = [0x6745_2301_u32, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476];
    for block in padded.chunks_exact(64) {
        let word = |at: usize| u32::from_le_bytes(block[at * 4..at * 4 + 4].try_into().unwrap());
        let [mut a, mut b, mut c, mut d] = state;
        for step in 0..64 {
            let (mixed, at) = match step / 16 {
                0 => ((b & c) | (!b & d), step),
                1 => ((d & b) | (!d & c), (5 * step + 1) % 16),
                2 => (b ^ c ^ d, (3 * step + 5) % 16),
                _ => (c ^ (b | !d), (7 * step) % 16),
            };
            let constant = (((step + 1) as f64).sin().abs() * 4_294_967_296.0) as u32;
            let sum = a
                .wrapping_add(mixed)
                .wrapping_add(constant)
                .wrapping_add(word(at));
            let turned = sum.rotate_left(TURNS[step / 16][step % 4]);
            (a, d, c, b) = (d, c, b, b.wrapping_add(turned));
        }
        for (sum, part) in state.iter_mut().zip([a, b, c, d]) {
            *sum = sum.wrapping_add(part);
        }
    }
    let mut digest = [0; 16];
    for (bytes, part) in digest.chunks_exact_mut(4).zip(state) {
        bytes.copy_from_slice(&part.to_le_bytes());
    }
    digest
}

/// The examples of RFC 1321 and RFC 2202.
#[test]
fn the_hash_is_the_one_everyone_else_has() {
    let hex = |bytes: [u8; 16]| bytes.map(|byte| format!("{byte:02x}")).concat();
    let digits = "1234567890".repeat(8);
    for (message, expected) in [
        ("", "d41d8cd98f00b204e9800998ecf8427e"),
        ("abc", "900150983cd24fb0d6963f7d28e17f72"),
        (digits.as_str(), "57edf4a22be3c955ac49da2e2107b67a"),
    ] {
        assert_eq!(hex(md5(message.as_bytes())), expected);
    }
    assert_eq!(
        hex(hmac_md5(&[0x0B; 16], b"Hi There")),
        "9294727a3638bb1c13f48ef8158bfc9d"
    );
}
