//! A small reader for the XML that WS-Discovery sends.
//!
//! It knows elements, attributes, text, CDATA and namespaces, the five
//! predefined entities and numeric references. A document type is refused, so
//! there are no other entities, and nothing outside the document is ever
//! looked at. Text never grows when it is read, so a document takes memory in
//! proportion to its size.

use std::borrow::Cow;

/// The deepest an element may be nested.
const MAX_DEPTH: usize = 32;
/// The most elements in one document.
const MAX_ELEMENTS: usize = 1024;
/// The most attributes on one element, namespace declarations included.
const MAX_ATTRIBUTES: usize = 32;

/// Why a document was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum XmlRefused {
    #[error("the document is not UTF-8")]
    NotUtf8,
    #[error("the document ends early")]
    Truncated,
    #[error("the document is not well formed")]
    Malformed,
    #[error("the document declares a document type")]
    DocumentType,
    #[error("the document uses an entity that XML does not predefine")]
    UnknownEntity,
    #[error("the document holds a character that XML does not allow")]
    ForbiddenChar,
    #[error("the document uses a namespace prefix it never declares")]
    UnknownPrefix,
    #[error("the document is nested more than 32 deep")]
    TooDeep,
    #[error("the document holds more than 1024 elements")]
    TooManyElements,
    #[error("an element has more than 32 attributes")]
    TooManyAttributes,
}

/// A name with its namespace's URI, as `(uri, local name)`.
pub(super) type Name<'n> = (&'n str, &'n str);

/// A whole document. Elements are numbered in the order they start.
pub(super) struct Document<'a> {
    elements: Vec<Element<'a>>,
}

struct Element<'a> {
    parent: Option<usize>,
    /// As written, with the prefix.
    tag: &'a str,
    attributes: Vec<(&'a str, Cow<'a, str>)>,
    text: String,
}

impl<'a> Document<'a> {
    pub(super) fn parse(bytes: &'a [u8]) -> Result<Self, XmlRefused> {
        let text = match std::str::from_utf8(bytes) {
            Ok(text) => text,
            // Cut in the middle of a character.
            Err(error) if error.error_len().is_none() => return Err(XmlRefused::Truncated),
            Err(_) => return Err(XmlRefused::NotUtf8),
        };
        let mut parser = Parser {
            rest: text.strip_prefix('\u{feff}').unwrap_or(text),
            document: Document {
                elements: Vec::new(),
            },
            open: Vec::new(),
        };
        parser.run()?;
        Ok(parser.document)
    }

    /// The first element, when it has this name.
    pub(super) fn root(&self, name: Name<'_>) -> Option<usize> {
        self.is(0, name).then_some(0)
    }

    /// The elements of this name directly inside `parent`.
    pub(super) fn children<'d>(
        &'d self,
        parent: usize,
        name: Name<'d>,
    ) -> impl Iterator<Item = usize> + 'd {
        self.elements
            .iter()
            .enumerate()
            .skip(parent + 1)
            .filter(move |(at, element)| element.parent == Some(parent) && self.is(*at, name))
            .map(|(at, _)| at)
    }

    pub(super) fn child(&self, parent: usize, name: Name<'_>) -> Option<usize> {
        self.children(parent, name).next()
    }

    /// The text directly inside an element, without the white space around it.
    pub(super) fn text(&self, element: usize) -> &str {
        self.elements
            .get(element)
            .map_or("", |element| element.text.trim())
    }

    pub(super) fn child_text(&self, parent: usize, name: Name<'_>) -> Option<&str> {
        self.child(parent, name).map(|child| self.text(child))
    }

    /// An attribute that has no prefix.
    pub(super) fn attribute(&self, element: usize, name: &str) -> Option<&str> {
        self.elements
            .get(element)?
            .attributes
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.as_ref())
    }

    /// Whether a name written in an element's text, such as `wsdp:Device`,
    /// means this one there.
    pub(super) fn means(&self, element: usize, written: &str, name: Name<'_>) -> bool {
        let (prefix, local) = split(written);
        local == name.1 && self.namespace(element, prefix) == Some(name.0)
    }

    fn is(&self, element: usize, name: Name<'_>) -> bool {
        self.elements
            .get(element)
            .is_some_and(|found| self.means(element, found.tag, name))
    }

    /// What a prefix stands for at an element. No prefix and no default
    /// namespace is the empty URI.
    fn namespace(&self, element: usize, prefix: &str) -> Option<&str> {
        let mut at = Some(element);
        while let Some(element) = at.and_then(|at| self.elements.get(at)) {
            for (key, value) in &element.attributes {
                let declared = match key.strip_prefix("xmlns") {
                    Some("") => Some(""),
                    Some(rest) => rest.strip_prefix(':'),
                    None => None,
                };
                if declared == Some(prefix) {
                    return Some(value);
                }
            }
            at = element.parent;
        }
        prefix.is_empty().then_some("")
    }
}

/// The prefix, empty when there is none, and the local name.
fn split(name: &str) -> (&str, &str) {
    name.split_once(':').unwrap_or(("", name))
}

struct Parser<'a> {
    rest: &'a str,
    document: Document<'a>,
    /// The elements that have started and not ended.
    open: Vec<usize>,
}

impl<'a> Parser<'a> {
    fn run(&mut self) -> Result<(), XmlRefused> {
        if self.rest.starts_with("<?xml") {
            self.until("?>")?;
        }
        while !self.rest.is_empty() {
            if self.eat("<!--") {
                self.until("-->")?;
            } else if self.eat("<![CDATA[") {
                let text = self.until("]]>")?;
                text.chars().try_for_each(check_char)?;
                self.add_text(text)?;
            } else if self.eat("</") {
                self.end_tag()?;
            } else if self.rest.starts_with("<!") {
                return Err(self.refuse_declaration());
            } else if self.rest.starts_with("<?") {
                // SOAP allows no processing instructions.
                return Err(XmlRefused::Malformed);
            } else if self.eat("<") {
                self.start_tag()?;
            } else {
                let end = self.rest.find('<').unwrap_or(self.rest.len());
                let text = decode(self.take(end))?;
                self.add_text(&text)?;
            }
        }
        if self.open.is_empty() && !self.document.elements.is_empty() {
            Ok(())
        } else {
            Err(XmlRefused::Truncated)
        }
    }

    fn eat(&mut self, token: &str) -> bool {
        match self.rest.strip_prefix(token) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    /// The next `bytes` bytes, which must end between characters.
    fn take(&mut self, bytes: usize) -> &'a str {
        let (taken, rest) = self.rest.split_at_checked(bytes).unwrap_or((self.rest, ""));
        self.rest = rest;
        taken
    }

    /// What comes before `end`, passing both.
    fn until(&mut self, end: &str) -> Result<&'a str, XmlRefused> {
        let (text, rest) = self.rest.split_once(end).ok_or(XmlRefused::Truncated)?;
        self.rest = rest;
        Ok(text)
    }

    /// What `<!` starts, when it is neither a comment nor CDATA.
    fn refuse_declaration(&self) -> XmlRefused {
        let cut_short = ["<!--", "<![CDATA[", "<!DOCTYPE"]
            .iter()
            .any(|token| token.starts_with(self.rest));
        if cut_short {
            XmlRefused::Truncated
        } else if self.rest.starts_with("<!DOCTYPE") {
            XmlRefused::DocumentType
        } else {
            XmlRefused::Malformed
        }
    }

    fn add_text(&mut self, text: &str) -> Result<(), XmlRefused> {
        let element = self
            .open
            .last()
            .and_then(|&at| self.document.elements.get_mut(at));
        match element {
            Some(element) => element.text.push_str(text),
            None if text.trim().is_empty() => {}
            None => return Err(XmlRefused::Malformed),
        }
        Ok(())
    }

    fn skip_space(&mut self) {
        self.rest = self.rest.trim_start_matches(is_space);
    }

    fn name(&mut self) -> Result<&'a str, XmlRefused> {
        let end = self
            .rest
            .find(|c| is_space(c) || matches!(c, '<' | '>' | '/' | '=' | '&' | '"' | '\''))
            .ok_or(XmlRefused::Truncated)?;
        let name = self.take(end);
        let (prefix, local) = split(name);
        if local.is_empty() || local.contains(':') || name.starts_with(':') {
            return Err(XmlRefused::Malformed);
        }
        prefix
            .chars()
            .chain(local.chars())
            .try_for_each(check_char)?;
        Ok(name)
    }

    fn start_tag(&mut self) -> Result<(), XmlRefused> {
        if self.document.elements.len() >= MAX_ELEMENTS {
            return Err(XmlRefused::TooManyElements);
        }
        if self.open.len() >= MAX_DEPTH {
            return Err(XmlRefused::TooDeep);
        }
        let parent = self.open.last().copied();
        if parent.is_none() && !self.document.elements.is_empty() {
            // A second root.
            return Err(XmlRefused::Malformed);
        }
        let tag = self.name()?;
        let mut attributes: Vec<(&'a str, Cow<'a, str>)> = Vec::new();
        let ended = loop {
            let before = self.rest.len();
            self.skip_space();
            if self.eat("/>") {
                break true;
            }
            if self.eat(">") {
                break false;
            }
            if self.rest.is_empty() || self.rest == "/" {
                return Err(XmlRefused::Truncated);
            }
            if self.rest.len() == before {
                return Err(XmlRefused::Malformed);
            }
            if attributes.len() >= MAX_ATTRIBUTES {
                return Err(XmlRefused::TooManyAttributes);
            }
            let (key, value) = self.attribute()?;
            if attributes.iter().any(|(earlier, _)| *earlier == key) {
                return Err(XmlRefused::Malformed);
            }
            attributes.push((key, value));
        };
        let at = self.document.elements.len();
        self.document.elements.push(Element {
            parent,
            tag,
            attributes,
            text: String::new(),
        });
        if self.document.namespace(at, split(tag).0).is_none() {
            return Err(XmlRefused::UnknownPrefix);
        }
        if !ended {
            self.open.push(at);
        }
        Ok(())
    }

    fn attribute(&mut self) -> Result<(&'a str, Cow<'a, str>), XmlRefused> {
        let key = self.name()?;
        self.skip_space();
        if !self.eat("=") {
            return Err(self.cut_or_malformed());
        }
        self.skip_space();
        let value = if self.eat("\"") {
            self.until("\"")?
        } else if self.eat("'") {
            self.until("'")?
        } else {
            return Err(self.cut_or_malformed());
        };
        if value.contains('<') {
            return Err(XmlRefused::Malformed);
        }
        Ok((key, decode(value)?))
    }

    fn end_tag(&mut self) -> Result<(), XmlRefused> {
        let name = self.name()?;
        self.skip_space();
        if !self.eat(">") {
            return Err(self.cut_or_malformed());
        }
        let open = self
            .open
            .pop()
            .and_then(|at| self.document.elements.get(at));
        match open {
            Some(element) if element.tag == name => Ok(()),
            Some(_) | None => Err(XmlRefused::Malformed),
        }
    }

    fn cut_or_malformed(&self) -> XmlRefused {
        if self.rest.is_empty() {
            XmlRefused::Truncated
        } else {
            XmlRefused::Malformed
        }
    }
}

fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

fn check_char(c: char) -> Result<(), XmlRefused> {
    match c {
        '\t' | '\r' | '\n' => Ok(()),
        '\u{0}'..='\u{1f}' | '\u{fffe}' | '\u{ffff}' => Err(XmlRefused::ForbiddenChar),
        _ => Ok(()),
    }
}

/// Puts in the characters that references stand for. Done once, so what a
/// reference yields is never read as another one.
fn decode(text: &str) -> Result<Cow<'_, str>, XmlRefused> {
    text.chars().try_for_each(check_char)?;
    let Some((first, mut rest)) = text.split_once('&') else {
        return Ok(Cow::Borrowed(text));
    };
    let mut decoded = first.to_owned();
    loop {
        let (reference, after) = rest.split_once(';').ok_or(XmlRefused::Malformed)?;
        decoded.push(referenced(reference)?);
        let Some((plain, next)) = after.split_once('&') else {
            decoded.push_str(after);
            return Ok(Cow::Owned(decoded));
        };
        decoded.push_str(plain);
        rest = next;
    }
}

fn referenced(reference: &str) -> Result<char, XmlRefused> {
    let code = match reference {
        "amp" => return Ok('&'),
        "lt" => return Ok('<'),
        "gt" => return Ok('>'),
        "quot" => return Ok('"'),
        "apos" => return Ok('\''),
        _ => reference
            .strip_prefix('#')
            .ok_or(XmlRefused::UnknownEntity)?,
    };
    let (digits, radix) = match code.strip_prefix('x') {
        Some(digits) => (digits, 16),
        None => (code, 10),
    };
    // Number parsing takes a sign, XML does not.
    if !digits.chars().all(|digit| digit.is_digit(radix)) {
        return Err(XmlRefused::Malformed);
    }
    let c = u32::from_str_radix(digits, radix)
        .ok()
        .and_then(char::from_u32)
        .ok_or(XmlRefused::ForbiddenChar)?;
    check_char(c)?;
    Ok(c)
}

/// Text made safe to stand between tags or in an attribute.
pub(super) fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            _ => escaped.push(c),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(text: &str) -> XmlRefused {
        match Document::parse(text.as_bytes()) {
            Ok(_) => panic!("{text} was read"),
            Err(error) => error,
        }
    }

    fn root_text(text: &str) -> String {
        let document = Document::parse(text.as_bytes()).unwrap();
        document.text(0).to_owned()
    }

    #[test]
    fn elements_are_found_by_uri_and_not_by_prefix() {
        let document = Document::parse(
            br#"<?xml version="1.0"?><!-- x -->
            <a:r xmlns:a="urn:1" xmlns:b="urn:2">
              <b:x>wrong</b:x><c:x xmlns:c="urn:1" k='v&amp;w'> right </c:x>
              <x xmlns="urn:3">default<b xmlns="">none</b></x>
            </a:r>"#,
        )
        .unwrap();
        let root = document.root(("urn:1", "r")).unwrap();
        assert_eq!(document.root(("urn:2", "r")), None);
        let x = document.child(root, ("urn:1", "x")).unwrap();
        assert_eq!(document.text(x), "right");
        assert_eq!(document.attribute(x, "k"), Some("v&w"));
        assert_eq!(document.child_text(root, ("urn:2", "x")), Some("wrong"));
        let default = document.child(root, ("urn:3", "x")).unwrap();
        assert_eq!(document.child_text(default, ("", "b")), Some("none"));
        assert_eq!(document.child(root, ("", "b")), None);
    }

    #[test]
    fn a_name_in_text_is_read_with_the_prefixes_in_force_there() {
        let document =
            Document::parse(br#"<r xmlns:p="urn:1"><t xmlns:p="urn:2">p:D D</t></r>"#).unwrap();
        assert!(document.means(1, "p:D", ("urn:2", "D")));
        assert!(!document.means(1, "p:D", ("urn:1", "D")));
        assert!(document.means(0, "p:D", ("urn:1", "D")));
        assert!(!document.means(0, "q:D", ("urn:1", "D")));
    }

    #[test]
    fn references_are_decoded_once() {
        assert_eq!(
            root_text("<r>&lt;&#65;&#x42;&gt;&quot;&apos;</r>"),
            "<AB>\"'"
        );
        assert_eq!(root_text("<r>&amp;lt;</r>"), "&lt;");
        assert_eq!(root_text("<r><![CDATA[&lt;<x>]]></r>"), "&lt;<x>");
    }

    #[test]
    fn document_types_and_entities_are_refused() {
        for text in [
            "<!DOCTYPE r><r/>",
            "<!DOCTYPE r [<!ENTITY a \"aaaa\"><!ENTITY b \"&a;&a;\">]><r>&b;</r>",
            "<!DOCTYPE r SYSTEM \"http://192.0.2.1/x\"><r/>",
            "<r><!DOCTYPE r></r>",
        ] {
            assert_eq!(refused(text), XmlRefused::DocumentType, "{text}");
        }
        assert_eq!(refused("<r>&b;</r>"), XmlRefused::UnknownEntity);
        assert_eq!(refused("<r k='&b;'/>"), XmlRefused::UnknownEntity);
        for text in ["<!doctype r><r/>", "<!ENTITY a \"b\"><r/>"] {
            assert_eq!(refused(text), XmlRefused::Malformed);
        }
    }

    #[test]
    fn bad_references_are_refused() {
        for (reference, why) in [
            ("&#0;", XmlRefused::ForbiddenChar),
            ("&#x1b;", XmlRefused::ForbiddenChar),
            ("&#xd800;", XmlRefused::ForbiddenChar),
            ("&#99999999999999999999;", XmlRefused::ForbiddenChar),
            ("&#;", XmlRefused::ForbiddenChar),
            ("&#+65;", XmlRefused::Malformed),
            ("&#xg;", XmlRefused::Malformed),
            ("&amp", XmlRefused::Malformed),
        ] {
            assert_eq!(refused(&format!("<r>{reference}</r>")), why, "{reference}");
        }
    }

    #[test]
    fn depth_elements_and_attributes_are_bounded() {
        let nested = |depth: usize| format!("{}{}", "<a>".repeat(depth), "</a>".repeat(depth));
        assert!(Document::parse(nested(32).as_bytes()).is_ok());
        assert_eq!(refused(&nested(33)), XmlRefused::TooDeep);
        assert_eq!(refused(&"<a>".repeat(10_000)), XmlRefused::TooDeep);
        let wide = |count: usize| format!("<r>{}</r>", "<a/>".repeat(count));
        assert!(Document::parse(wide(1023).as_bytes()).is_ok());
        assert_eq!(refused(&wide(1024)), XmlRefused::TooManyElements);
        let many = |count: usize| {
            let keys: String = (0..count).map(|key| format!(" k{key}=''")).collect();
            format!("<r{keys}/>")
        };
        assert!(Document::parse(many(32).as_bytes()).is_ok());
        assert_eq!(refused(&many(33)), XmlRefused::TooManyAttributes);
    }

    #[test]
    fn what_is_not_well_formed_is_refused() {
        for text in [
            "<a></b>",
            "<a/><b/>",
            "x<a/>",
            "<a/>x",
            "</a>",
            "<a k/>",
            "<a k=v/>",
            "<a k='1' k='2'/>",
            "<a k='1'j='2'/>",
            "<a k='<'/>",
            "< a/>",
            "<a:/>",
            "<:a/>",
            "<a:b:c xmlns:a='u'/>",
            "<r><?php x ?></r>",
        ] {
            assert_eq!(refused(text), XmlRefused::Malformed, "{text}");
        }
        assert_eq!(refused("<p:a/>"), XmlRefused::UnknownPrefix);
        assert_eq!(refused(""), XmlRefused::Truncated);
        assert_eq!(refused("<a>\u{1}</a>"), XmlRefused::ForbiddenChar);
        assert!(matches!(
            Document::parse(b"<a>\xff</a>"),
            Err(XmlRefused::NotUtf8)
        ));
    }

    #[test]
    fn every_prefix_is_refused_without_a_panic() {
        let text = "<?xml version='1.0'?><!--c--><p:a xmlns:p='u' k=\"é&#233;\">\
                    t&amp;é<![CDATA[x]]><b /></p:a>";
        assert!(Document::parse(text.as_bytes()).is_ok());
        for length in 0..text.len() {
            assert!(
                Document::parse(&text.as_bytes()[..length]).is_err(),
                "{length} bytes"
            );
        }
    }

    #[test]
    fn escaped_text_reads_back_the_same() {
        let text = "a<b>&\"c'&amp;";
        assert_eq!(root_text(&format!("<r>{}</r>", escape(text))), text);
    }
}
