# Sourced by test.sh, which runs one of these functions on the server. ASCII only: what a console
# reads is in a code page of its own.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Get-Root($share) { (Get-SmbShare -Name $share).Path }

# Every share a client is shown, with commas between them.
function Show-Shares {
  (Get-SmbShare | Where-Object {
    $_.ShareType -eq 'FileSystemDirectory' -and -not $_.Special -and $_.Name -notlike '*$'
  }).Name -join ','
}

# Fails unless the tests may have the share to themselves.
function Assert-Empty($share) {
  if (Get-ChildItem -Force (Get-Root $share)) { throw "the share $share is not empty" }
}

# Only for a share that Assert-Empty let pass. A link is removed, and not what it leads to.
function Clear-Share($share) {
  $root = Get-Root $share
  if ($root.Length -lt 4) { throw "the share $share is a whole volume" }
  foreach ($entry in [IO.Directory]::GetFileSystemEntries("\\?\$root")) {
    if ([IO.Directory]::Exists($entry)) { cmd /c rd /s /q $entry } else {
      [IO.File]::SetAttributes($entry, 'Normal')
      [IO.File]::Delete($entry)
    }
  }
  Assert-Empty $share
}

# The same files as testing/samba/seed.sh. Each name is Base64 of its UTF-8.
function Add-Seed($share, $names) {
  $root = Get-Root $share
  [void][IO.Directory]::CreateDirectory("$root\seed")
  [IO.File]::WriteAllText("$root\seed\read-only", 'bytes' + [char]10)
  [IO.File]::SetAttributes("$root\seed\read-only", 'ReadOnly')

  [void][IO.Directory]::CreateDirectory("$root\large")
  $large = [IO.File]::Create("$root\large\file")
  $large.Close()
  fsutil sparse setflag "$root\large\file" | Out-Null
  $large = [IO.File]::Open("$root\large\file", 'Open')
  foreach ($marker in @(4294967297, 'past four gib 01'), @(5368709120, 'the last bytes 2')) {
    $large.Position = $marker[0]
    $large.Write([Text.Encoding]::ASCII.GetBytes($marker[1]), 0, 16)
  }
  $large.Close()

  foreach ($name in $names) {
    $name = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($name)).Replace('/', '\')
    $file = "\\?\$root\names\$name"
    [void][IO.Directory]::CreateDirectory($file.Substring(0, $file.LastIndexOf('\')))
    [IO.File]::WriteAllText($file, 'found' + [char]10)
  }
}

# Each check is a kind, what is expected and a path, as the tests print them.
function Test-Held($share, $checks) {
  $root = Get-Root $share
  $wrong = 0
  foreach ($check in $checks) {
    $kind, $expected, $path = $check.Split(' ', 3)
    $file = Join-Path $root $path.Replace('/', '\')
    $held = switch ($kind) {
      'sha256' { (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash.ToLower() }
      'links' { @(fsutil hardlink list $file).Count }
      # The low half of a 128-bit id, which is all of it on NTFS.
      'inode' {
        $id = (fsutil file queryfileid $file) -replace '^.*0x', ''
        [Convert]::ToUInt64($id.Substring($id.Length - 16), 16)
      }
      default { throw "unknown check: $kind" }
    }
    if ("$held" -ne $expected) { $wrong++; "$kind of $path is $held, not $expected" }
  }
  "$(@($checks).Count) checked, $wrong wrong"
  if ($wrong) { exit 1 }
}
