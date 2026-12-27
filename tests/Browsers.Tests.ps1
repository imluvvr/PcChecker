# Runs on Windows, and on Linux where the system SQLite stands in for winsqlite3.dll.
BeforeDiscovery {
    $onWindows = $PSVersionTable.PSEdition -ne 'Core' -or $IsWindows
    $script:HasSqlite = $onWindows -or [bool](Get-ChildItem /usr/lib, /lib, /usr/lib64 -Filter 'libsqlite3.so*' -Recurse -ErrorAction SilentlyContinue)
}

BeforeAll {
    $root = Split-Path $PSScriptRoot
    if (-not ('PcCheck.Browsers' -as [type])) {
        $code = foreach ($f in '00-Common.cs', '30-Sqlite.cs', '31-Browsers.cs', '32-UrlAnalysis.cs') { [IO.File]::ReadAllText("$root/src/native/$f") }
        Add-Type -TypeDefinition ($code -join "`n")
    }
    if (-not ('BrowserTest.Sql' -as [type])) {
        Add-Type -TypeDefinition @'
namespace BrowserTest {
    using System; using System.Runtime.InteropServices; using System.Text;
    public static class Sql {
        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_open(byte[] path, out IntPtr db);
        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_exec(IntPtr db, byte[] sql, IntPtr cb, IntPtr arg, IntPtr err);
        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_close(IntPtr db);
        static byte[] Z(string s) { return Encoding.UTF8.GetBytes(s + "\0"); }
        public static IntPtr Open(string path) { IntPtr db; if (sqlite3_open(Z(path), out db) != 0) throw new Exception("open"); return db; }
        public static void Run(IntPtr db, string sql) { int rc = sqlite3_exec(db, Z(sql), IntPtr.Zero, IntPtr.Zero, IntPtr.Zero); if (rc != 0) throw new Exception("exec " + rc + ": " + sql); }
        public static void Close(IntPtr db) { sqlite3_close(db); }
        public static void Make(string path, string sql) { IntPtr db = Open(path); try { Run(db, sql); } finally { Close(db); } }
    }
}
'@
    }
    if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows -and -not ('BrowserTest.Map' -as [type])) {
        Add-Type -TypeDefinition @'
namespace BrowserTest {
    using System; using System.Reflection; using System.Runtime.InteropServices;
    public static class Map {
        public static void Use(Assembly a) { NativeLibrary.SetDllImportResolver(a, (name, asm, path) => name == "winsqlite3.dll" ? NativeLibrary.Load("libsqlite3.so.0") : IntPtr.Zero); }
    }
}
'@
        [BrowserTest.Map]::Use([PcCheck.Browsers].Assembly)
        [BrowserTest.Map]::Use([BrowserTest.Sql].Assembly)
    }

    $script:CheatsText = [IO.File]::ReadAllText("$root/src/rules/cheats.json")
    $script:Cheats = $CheatsText | ConvertFrom-Json
    $script:Rules = New-Object PcCheck.UrlRules $CheatsText
    $script:UrlRuleIds = ([IO.File]::ReadAllText("$root/src/rules/rules.URL_.json") | ConvertFrom-Json).rules

    # Fixed test data, so these tests do not depend on what cheats.json lists today.
    $script:TestRules = New-Object PcCheck.UrlRules @'
{"families":[{"name":"Foo Cheat","tokens":["foocheat"]}],
 "domains":[{"domain":"vendor.example","kind":"vendor"},{"domain":"shop.example","kind":"marketplace"},{"domain":"forum.example","kind":"forum"}],
 "hashes":[{"sha256":"abababababababababababababababababababababababababababababababab","name":"Foo loader"}],
 "urlHosts":{"shorteners":["sho.rt"],"lockers":["lock.example"],"fileHosts":["files.example"],"chatCdn":["cdn.chat.example"]}}
'@
    function Get-Findings([string]$Target, [string[]]$Chain, [string[]]$Pages, [string]$Mime, [string]$Sha256, $With = $script:TestRules) {
        $f = New-Object PcCheck.DownloadFacts
        $f.Target = $Target
        foreach ($u in $Chain) { $f.Chain.Add($u) }
        foreach ($u in $Pages) { if ($u) { $f.Pages.Add($u) } }
        $f.Mime = $Mime; $f.Sha256 = $Sha256
        , [PcCheck.UrlAnalysis]::Analyze($f, $With)
    }
    function Get-Ids { $r = Get-Findings @args; @($r | ForEach-Object { $_.RuleId }) }
}

Describe 'Redaction' {
    It 'keeps ordinary URLs' {
        foreach ($u in 'https://example.com/a/b.exe', 'https://example.com/?id=5&name=tool&page=2#part-two', 'http://[2001:db8::1]:8080/x', '') { [PcCheck.UrlAnalysis]::Redact($u) | Should -BeExactly $u }
    }
    It 'removes <Name>' -ForEach @(
        'token', 'access_token', 'sig', 'Signature', 'X-Amz-Signature', 'X-Amz-Credential', 'X-Amz-Security-Token', 'X-Goog-Signature', 'hm', 'key', 'api_key', 'AUTH', 'password', 'Key-Pair-Id', 'Policy', 'sess%69on', '%74oken' | ForEach-Object { @{ Name = $_ } }
    ) {
        [PcCheck.UrlAnalysis]::Redact("https://h.example/f.zip?a=1&$Name=SeCrEt&b=2") | Should -BeExactly "https://h.example/f.zip?a=1&$Name=[redacted]&b=2"
    }
    It 'removes user names and passwords in front of the host' {
        [PcCheck.UrlAnalysis]::Redact('https://bob:hunter2@h.example/x') | Should -BeExactly 'https://[redacted]@h.example/x'
        [PcCheck.UrlAnalysis]::Redact('https://bob:hunter2@h.example') | Should -Not -Match 'hunter2'
        [PcCheck.UrlAnalysis]::Redact('https://h.example/@user/file') | Should -BeExactly 'https://h.example/@user/file'
    }
    It 'removes secrets in nested, twice escaped and base64 URLs' {
        $inner = 'https://h.example/f?token=SeCrEt&v=1'
        $once = [Uri]::EscapeDataString($inner)
        $b64 = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($inner))
        foreach ($v in $inner.Split('&')[0], $once, [Uri]::EscapeDataString($once), $b64) {
            $r = [PcCheck.UrlAnalysis]::Redact("https://r.example/go?url=$v")
            $r | Should -Not -Match 'SeCrEt'
            $r | Should -Not -Match ([regex]::Escape($b64))
            $r | Should -Match 'redacted'
            $r | Should -Match 'h\.example'
        }
    }
    It 'removes tokens in fragments and paths' {
        [PcCheck.UrlAnalysis]::Redact('https://h.example/cb#access_token=SeCrEt&x=1') | Should -BeExactly 'https://h.example/cb#access_token=[redacted]&x=1'
        [PcCheck.UrlAnalysis]::Redact('https://mega.example/file/abc#Zm9vYmFyMTIzNDU2Nzg5MEFCQ0RFRg') | Should -BeExactly 'https://mega.example/file/abc#[redacted]'
        [PcCheck.UrlAnalysis]::Redact('https://api.example/file/bot12345:AAbbCC/documents/a.exe') | Should -BeExactly 'https://api.example/file/bot[redacted]/documents/a.exe'
        [PcCheck.UrlAnalysis]::Redact('https://h.example/dl/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln/a.zip') | Should -BeExactly 'https://h.example/dl/[redacted]/a.zip'
        [PcCheck.UrlAnalysis]::Redact('https://h.example/a;jsessionid=ABC123?x=1') | Should -BeExactly 'https://h.example/a;jsessionid=[redacted]?x=1'
    }
    It 'shortens data URLs and very long URLs' {
        [PcCheck.UrlAnalysis]::Redact('data:application/zip;base64,' + 'QUJD' * 1000).Length | Should -BeLessThan 80
        [PcCheck.UrlAnalysis]::Redact('https://h.example/' + 'a' * 100000).Length | Should -BeLessThan 9000
    }
}

Describe 'URL parsing' {
    It 'reads the host as a browser does: <Url>' -ForEach @(
        @{ Url = 'https://good.example@evil.example/x'; H = 'evil.example' }
        @{ Url = 'https:\\evil.example\x'; H = 'evil.example' }
        @{ Url = 'https:/evil.example/x'; H = 'evil.example' }
        @{ Url = 'HTTPS://EVIL.example.:443/x'; H = 'evil.example' }
        @{ Url = 'blob:https://web.example/1234'; H = 'web.example' }
        @{ Url = 'http://[2001:db8::1]:80/x'; H = '[2001:db8::1]' }
        @{ Url = 'https://%65vil.example/'; H = 'evil.example' }
        @{ Url = 'C:\Users\a.exe'; H = '' }
        @{ Url = 'https://'; H = '' }
        @{ Url = '://x'; H = '' }
    ) { [PcCheck.UrlParts]::Parse($Url).Host | Should -BeExactly $H }

    It 'reads IPv4 address <Text>' -ForEach @(
        @{ Text = '8.8.8.8'; Ok = $true; Value = 0x08080808; Plain = $true }
        @{ Text = '134744072'; Ok = $true; Value = 0x08080808; Plain = $false }
        @{ Text = '0x8080808'; Ok = $true; Value = 0x08080808; Plain = $false }
        @{ Text = '010.8.2056'; Ok = $true; Value = 0x08080808; Plain = $false }
        @{ Text = '1.2.3.256'; Ok = $false }
        @{ Text = '1.2.3.4.5'; Ok = $false }
        @{ Text = '4294967296'; Ok = $false }
        @{ Text = 'dead.beef'; Ok = $false }
        @{ Text = ''; Ok = $false }
    ) {
        $a = [uint32]0; $p = $false
        [PcCheck.UrlAnalysis]::TryIPv4($Text, [ref]$a, [ref]$p) | Should -Be $Ok
        if ($Ok) { $a | Should -Be $Value; $p | Should -Be $Plain }
    }
}

Describe 'Judgement' {
    It 'matches a domain and its subdomains only' {
        Get-Ids 'C:\a.exe' 'https://dl.vendor.example/a.exe' | Should -Be @('URL_CHEAT_VENDOR', 'URL_CHEAT_SITE_FILE')
        Get-Ids 'C:\a.exe' 'https://notvendor.example/a.exe' | Should -BeNullOrEmpty
        Get-Ids 'C:\a.exe' 'https://vendor.example.com/a.exe' | Should -BeNullOrEmpty
        Get-Ids 'C:\a.exe' 'https://x.example/vendor.example/a.exe' | Should -BeNullOrEmpty
    }
    It 'tells the source of the file from the page' {
        Get-Ids 'C:\a.zip' 'https://cdn.example/a.zip' 'https://vendor.example/buy' | Should -Be @('URL_CHEAT_VENDOR_PAGE', 'URL_CHEAT_SITE_FILE')
        Get-Ids 'C:\a.pdf' 'https://cdn.example/a.pdf' 'https://shop.example/' | Should -Be @('URL_CHEAT_MARKET')
        Get-Ids 'C:\a.exe' 'https://cdn.example/a.exe' 'https://www.forum.example/t' | Should -Be @('URL_CHEAT_FORUM')
    }
    It 'names the strongest site once' {
        Get-Ids 'C:\a.png' 'https://forum.example/a', 'https://vendor.example/a.png' 'https://shop.example/' | Should -Be @('URL_CHEAT_VENDOR')
    }
    It 'finds a listed site inside another link' {
        Get-Ids 'C:\a.png' 'https://r.example/go?u=https%3A%2F%2Fvendor.example%2Fa' | Should -Be @('URL_CHEAT_VENDOR_PAGE')
        $b = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes('https://vendor.example/a'))
        Get-Ids 'C:\a.zip' "https://r.example/go?u=$b" | Should -Be @('URL_CHEAT_VENDOR_PAGE', 'URL_CHEAT_SITE_FILE', 'URL_ENCODED')
    }
    It 'finds names as whole words' {
        Get-Ids 'C:\x.png' 'https://git.example/me/foo-cheat-v2/x.png' | Should -Be @('URL_CHEAT_NAME')
        Get-Ids 'C:\x.png' 'https://git.example/me/FooCheatLoader/x.png' | Should -Be @('URL_CHEAT_NAME')
        Get-Ids 'C:\x.png' 'https://git.example/me/foocheater/x.png' | Should -BeNullOrEmpty
    }
    It 'knows a file by its hash' { Get-Ids 'C:\x.bin' 'https://a.example/x' '' '' ('ab' * 32) | Should -Be @('URL_HASH_KNOWN') }
    It 'tells a published injector from a cheat' {
        foreach ($h in $Cheats.hashes) { @((Get-Findings 'C:\x.bin' 'https://a.example/x' '' '' $h.sha256 $Rules).RuleId) | Should -Be 'URL_HASH_TOOL' }
    }
    It 'flags <Id>' -ForEach @(
        @{ Id = 'URL_SHORTENER'; T = 'a.exe'; U = 'https://sho.rt/x', 'https://a.example/a.exe' }
        @{ Id = 'URL_LINK_LOCKER'; T = 'a.exe'; U = 'https://a.example/a.exe'; P = 'https://lock.example/12' }
        @{ Id = 'URL_FILE_HOST'; T = 'a.zip'; U = , 'https://s3.files.example/a.zip' }
        @{ Id = 'URL_CHAT_PROGRAM'; T = 'a.exe'; U = , 'https://cdn.chat.example/1/2/a.exe' }
        @{ Id = 'URL_CHAT_ARCHIVE'; T = 'a.rar'; U = , 'https://cdn.chat.example/1/2/a.rar' }
        @{ Id = 'URL_RAW_IP'; T = 'a.exe'; U = , 'http://8.8.8.8/a.exe' }
        @{ Id = 'URL_RAW_IP'; T = 'a.exe'; U = , 'http://134744072/a.exe' }
        @{ Id = 'URL_RAW_IP'; T = 'a.exe'; U = , 'http://[2001:db8::1]/a.exe' }
        @{ Id = 'URL_PUNYCODE'; T = 'a.exe'; U = , 'https://xn--exmple-cua.example/a.exe' }
        @{ Id = 'URL_USERINFO'; T = 'a.exe'; U = , 'https://good.example@bad.example/a.exe' }
        @{ Id = 'URL_ENCODED'; T = 'a.exe'; U = , 'https://a.example/%61%2E%65%78%65' }
        @{ Id = 'URL_ENCODED'; T = 'a.exe'; U = , 'https://a.example/x?d=TVqQAAMAAAAEAAAA' }
        @{ Id = 'URL_ENCODED'; T = 'a.exe'; U = , 'data:application/octet-stream;base64,TVqQ' }
        @{ Id = 'URL_TYPE_MISMATCH'; T = 'a.exe'; U = , 'https://a.example/a.pdf' }
        @{ Id = 'URL_NAME_DISGUISED'; T = 'invoice.pdf.exe'; U = , 'https://a.example/x' }
        @{ Id = 'URL_ARCHIVE_PASSWORD'; T = 'tool pass 1234.zip'; U = , 'https://a.example/x' }
        @{ Id = 'URL_ARCHIVE_PASSWORD'; T = 'tool.zip'; U = , 'https://a.example/x?pw=1234' }
        @{ Id = 'URL_LONG_CHAIN'; T = 'a.exe'; U = 'https://1.example/', 'https://2.example/', 'https://3.example/', 'https://4.example/', 'https://5.example/a.exe' }
    ) { Get-Ids "C:\$T" $U $P | Should -Be @($Id) }

    It 'flags a reversed file name and shows the character' {
        $f = Get-Findings ('C:\inv' + [char]0x202E + 'fdp.exe') 'https://a.example/x'
        $f[0].RuleId | Should -Be 'URL_NAME_DISGUISED'
        $f[0].Detail | Should -Match '<U\+202E>'
        $f[0].Detail.IndexOf([char]0x202E) | Should -Be -1
    }
    It 'stays quiet about ordinary downloads' {
        Get-Ids 'C:\setup.exe' 'https://github.com/a/b/releases/download/v1/setup.exe', 'https://objects.githubusercontent.com/x?X-Amz-Date=20240101T000000Z&response-content-disposition=attachment%3B%20filename%3Dsetup.exe' 'https://github.com/a/b' '' '' $script:Rules | Should -BeNullOrEmpty
        Get-Ids 'C:\photo.jpg' 'https://sho.rt/x', 'https://files.example/photo.jpg' | Should -BeNullOrEmpty
        Get-Ids 'C:\nas.zip' 'http://192.168.1.5/nas.zip' | Should -BeNullOrEmpty
        Get-Ids 'C:\password manager.zip' 'https://a.example/x' | Should -BeNullOrEmpty
        Get-Ids 'C:\setup.v1.2.exe' 'https://a.example/my%20file%20(1).exe' | Should -BeNullOrEmpty
    }
    It 'never throws on hostile text' {
        $rnd = New-Object Random 7
        $alphabet = 'htps:/\?#&=%@.[]0x9aZ;,+-_ ' + [char]0xD800 + [char]0 + [char]0x202E
        for ($i = 0; $i -lt 3000; $i++) {
            $s = 'https://'.Substring(0, $rnd.Next(9)) + -join (1..$rnd.Next(1, 60) | ForEach-Object { $alphabet[$rnd.Next($alphabet.Length)] })
            $null = [PcCheck.UrlAnalysis]::Redact($s)
            $null = Get-Findings $s $s, $s $s
        }
    }
    It 'handles deeply nested and huge links quickly' {
        $u = 'https://a.example/x'
        1..12 | ForEach-Object { $u = 'https://a.example/?u=' + [Uri]::EscapeDataString($u) }
        $big = 'https://a.example/?' + ('u=https%3A%2F%2Fa.example&' * 20000)
        $w = [Diagnostics.Stopwatch]::StartNew()
        foreach ($s in $u, $big) { $null = [PcCheck.UrlAnalysis]::Redact($s); $null = Get-Findings 'a.exe' $s }
        $w.ElapsedMilliseconds | Should -BeLessThan 5000
    }
}

Describe 'JSON reader' {
    It 'reads values' {
        $o = [PcCheck.BrowserJson]::Parse('{"a":[1,-2.5e2,true,null,"x\u0041\n"],"b":{}}')
        [PcCheck.BrowserJson]::Items($o, 'a')[1] | Should -Be -250
        [PcCheck.BrowserJson]::Items($o, 'a')[4] | Should -BeExactly "xA`n"
    }
    It 'rejects <Text>' -ForEach @('', '{', '[1,]', '{"a"}', '"\u12"', '1 2', 'nul', ('[' * 500) | ForEach-Object { @{ Text = $_ } }) {
        $caught = $null
        try { $null = [PcCheck.BrowserJson]::Parse($Text) } catch { $caught = $_.Exception.GetBaseException() }
        $caught | Should -BeOfType ([FormatException])
    }
}

Describe 'Detection data' {
    It 'has a scoring rule for every finding the code can emit' {
        $code = [IO.File]::ReadAllText("$(Split-Path $PSScriptRoot)/src/native/32-UrlAnalysis.cs")
        $used = [regex]::Matches($code, '"(URL_[A-Z_]+)"') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
        $UrlRuleIds.PSObject.Properties.Name | Sort-Object | Should -Be $used
        @($UrlRuleIds.PSObject.Properties | Where-Object { $_.Value.definitive }).Name | Should -Be 'URL_HASH_KNOWN'
    }
    It 'keeps file hosts, shorteners and lockers weak even together' {
        $sum = 0
        foreach ($id in 'URL_FILE_HOST', 'URL_SHORTENER', 'URL_CHAT_ARCHIVE') { $sum += $UrlRuleIds.$id.weight }
        $sum | Should -BeLessThan 15
        ($sum + $UrlRuleIds.URL_LINK_LOCKER.weight + $UrlRuleIds.URL_ARCHIVE_PASSWORD.weight) | Should -BeLessThan 40
    }
    It 'gives every family and domain a source, and lists each token and domain once' {
        foreach ($e in @($Cheats.families) + @($Cheats.domains) + @($Cheats.hashes) + @($Cheats.versionValues)) { $e.source | Should -Not -BeNullOrEmpty }
        $t = @($Cheats.families.tokens); @($t | Sort-Object -Unique).Count | Should -Be $t.Count
        $d = @($Cheats.domains.domain); @($d | Sort-Object -Unique).Count | Should -Be $d.Count
        $d | Should -Match '^[a-z0-9-]+(\.[a-z0-9-]+)+$'
        @($Cheats.domains.kind | Sort-Object -Unique) | Should -Be @('forum', 'marketplace', 'vendor')
    }
    It 'keeps generic words out of the families' {
        foreach ($w in 'client', 'launcher', 'loader', 'overlay', 'external', 'phantom', 'meta', 'zen', 'sky', 'mod', 'menu') { $Cheats.weakTokens | Should -Contain $w; $Cheats.families.tokens | Should -Not -Contain $w }
    }
    It 'carries the hashed version values of v1, and only the file description is definitive' {
        $Cheats.versionValues.Count | Should -Be 3
        $Cheats.versionValues.sha512 | Should -Match '^[0-9A-F]{128}$'
        ($Cheats.versionValues | Where-Object field -EQ 'CompanyName').definitive | Should -BeFalse
        @($Cheats.versionValues | Where-Object definitive).field | Should -Be 'FileDescription'
    }
}

Describe 'Finding browsers' {
    It 'finds every browser, profile and layout, and nothing twice' {
        $local = "$TestDrive/find/AppData/Local"; $roam = "$TestDrive/find/AppData/Roaming"
        $files = "$local/Google/Chrome/User Data/Default/History", "$local/Google/Chrome/User Data/Profile 1/History", "$local/Google/Chrome/User Data/Snapshots/120.0.1/Default/History",
        "$local/Google/Chrome SxS/User Data/Default/History", "$local/Vivaldi/User Data/Default/History", "$local/Some/New Browser/User Data/Guest Profile/History",
        "$roam/Opera Software/Opera Stable/History", "$roam/Opera Software/Opera GX Stable/Default/History", "$roam/Opera Software/Opera GX Stable/_side_profiles/77_a/Default/History",
        "$roam/Mozilla/Firefox/Profiles/ab.default/places.sqlite", "$roam/zen/Profiles/x.Default (release)/places.sqlite", "$roam/librewolf/Profiles/y/places.sqlite",
        "$local/Packages/Mozilla.Firefox_abc/LocalCache/Roaming/Mozilla/Firefox/Profiles/s.default/places.sqlite", "$TestDrive/elsewhere/places.sqlite"
        foreach ($f in $files) { $null = New-Item -ItemType File -Force $f }
        Set-Content "$roam/Mozilla/Firefox/profiles.ini" "[Profile0]`nPath=Profiles/ab.default`n[Profile1]`nIsRelative=0`nPath=$TestDrive/elsewhere`n[Profile2]`nPath=\\server\share"
        $u = New-Object PcCheck.UserProfile; $u.Name = 'ann'; $u.Path = "$TestDrive/find"
        $errors = New-Object System.Collections.Generic.List[string]
        $found = [PcCheck.BrowserFinder]::Find($u, [Action[string]] { param($m) $errors.Add($m) })
        $errors | Should -BeNullOrEmpty
        @($found.Path | ForEach-Object { $_.Replace('\', '/') } | Sort-Object) | Should -Be @($files | ForEach-Object { $_.Replace('\', '/') } | Sort-Object)
        @($found.Browser | Sort-Object -Unique) | Should -Be @('Chrome', 'Chrome Canary', 'Firefox', 'LibreWolf', 'New Browser', 'Opera', 'Opera GX', 'Vivaldi', 'Zen')
        @($found | Where-Object Snapshot).Count | Should -Be 1
    }
}

Describe 'Time and path conversion' {
    It 'converts Chromium times' {
        [PcCheck.Browsers]::ChromiumTime(13350000000000000).ToString('s') | Should -Be '2024-01-17T21:20:00'
        [PcCheck.Browsers]::ChromiumTime(1300000000).ToString('s') | Should -Be '2011-03-13T07:06:40'
        foreach ($v in 0, -5, [long]::MaxValue) { [PcCheck.Browsers]::ChromiumTime($v) | Should -BeNullOrEmpty }
    }
    It 'converts file addresses' {
        [PcCheck.Browsers]::FileUriToPath('file:///C:/Users/J%C3%B6rg/a%20b.exe') | Should -BeExactly ('C:\Users\J' + [char]0xF6 + 'rg\a b.exe')
        [PcCheck.Browsers]::FileUriToPath('file://nas/share/a.exe') | Should -BeExactly '\\nas\share\a.exe'
        [PcCheck.Browsers]::FileUriToPath('https://x/') | Should -BeNullOrEmpty
        [PcCheck.Browsers]::FileUriToPath('file:') | Should -BeNullOrEmpty
    }
}

Describe 'Reading databases' -Skip:(-not $HasSqlite) {
    BeforeAll {
        $script:NewSchema = 'CREATE TABLE downloads(id INTEGER PRIMARY KEY,guid TEXT,current_path TEXT,target_path TEXT,start_time INTEGER,received_bytes INTEGER,total_bytes INTEGER,state INTEGER,danger_type INTEGER,interrupt_reason INTEGER,hash BLOB,end_time INTEGER,opened INTEGER,referrer TEXT,site_url TEXT,tab_url TEXT,tab_referrer_url TEXT,mime_type TEXT);' +
        'CREATE TABLE downloads_url_chains(id INTEGER,chain_index INTEGER,url TEXT,PRIMARY KEY(id,chain_index));CREATE TABLE urls(id INTEGER,url TEXT);INSERT INTO urls VALUES(1,''https://private.example/browsing'');'
        function Get-Row($Id, $Target, $Url, $Tab = '') { "INSERT INTO downloads VALUES($Id,'','$Target','$Target',13350000000000000,123,123,1,0,0,x'',13350000060000000,1,'','','$Tab','','');INSERT INTO downloads_url_chains VALUES($Id,1,'$Url'),($Id,0,'https://first.example/');" }
        function New-Context($Name) {
            $c = New-Object PcCheck.ScanContext
            $c.WorkDir = "$TestDrive/$Name-work"; $null = New-Item -ItemType Directory $c.WorkDir
            $u = New-Object PcCheck.UserProfile; $u.Name = 'ann'; $u.Path = "$TestDrive/$Name"; $c.Users.Add($u)
            $c.Rules['cheats.json'] = $script:CheatsText
            $c
        }
        function New-Db($Name, $Rel, $Sql) { $p = "$TestDrive/$Name/AppData/$Rel"; $null = New-Item -ItemType Directory -Force (Split-Path $p); [BrowserTest.Sql]::Make($p, $Sql); $p }
    }

    It 'reads Chromium downloads of every profile and leaves nothing behind' {
        $u = [char]0xF6 + [char]0x65E5
        $p = New-Db all 'Local/Google/Chrome/User Data/Default/History' ($NewSchema + (Get-Row 1 "C:\Users\ann\$u.exe" 'https://cdn.example/x.exe?token=SeCrEt' 'https://neverlose.cc/market') + (Get-Row 2 'C:\b.pdf' 'https://a.example/b.pdf'))
        $null = New-Db all 'Local/Microsoft/Edge/User Data/Profile 3/History' ($NewSchema + (Get-Row 1 'C:\e.exe' 'https://a.example/e.exe'))
        $before = (Get-FileHash $p).Hash
        $c = New-Context all
        $r = & "$(Split-Path $PSScriptRoot)/src/collectors/Browsers.ps1" -Ctx $c
        $r.Status | Should -Be 'ok' -Because ($r.Errors -join '; ')
        $r.Downloads.Count | Should -Be 3
        $d = $r.Downloads | Where-Object TargetPath -Like '*.exe' | Where-Object Browser -EQ 'Chrome'
        $d.TargetPath | Should -BeExactly "C:\Users\ann\$u.exe"
        $d.Url | Should -BeExactly 'https://cdn.example/x.exe?token=[redacted]'
        $d.Chain | Should -Be @('https://first.example/', 'https://cdn.example/x.exe?token=[redacted]')
        $d.State | Should -Be 'Complete'; $d.Bytes | Should -Be 123; $d.User | Should -Be 'ann'
        $d.TimeUtc.ToString('s') | Should -Be '2024-01-17T21:21:00'
        $d.Findings.RuleId | Should -Be @('URL_CHEAT_VENDOR_PAGE', 'URL_CHEAT_SITE_FILE')
        ($r | ConvertTo-Json -Depth 8) | Should -Not -Match 'private\.example|SeCrEt'
        Get-ChildItem $c.WorkDir | Should -BeNullOrEmpty
        (Get-FileHash $p).Hash | Should -Be $before
        $r.Tables[0].Rows.Count | Should -Be 2
    }
    It 'reads the oldest and other shortened schemas' {
        $null = New-Db old 'Local/Chromium/User Data/Default/History' "CREATE TABLE downloads(id INTEGER PRIMARY KEY,full_path TEXT,url TEXT,start_time INTEGER,received_bytes INTEGER,total_bytes INTEGER,state INTEGER);INSERT INTO downloads VALUES(1,'C:\o.zip','https://a.example/o.zip',1300000000,5,5,1);"
        $r = [PcCheck.Browsers]::Run((New-Context old))
        $r.Status | Should -Be 'ok'
        $r.Downloads[0].TargetPath | Should -Be 'C:\o.zip'; $r.Downloads[0].Url | Should -Be 'https://a.example/o.zip'; $r.Downloads[0].TimeUtc.Year | Should -Be 2011
    }
    It 'sees downloads that are only in the write-ahead log of an open database' {
        $p = New-Db wal 'Local/Google/Chrome/User Data/Default/History' ('PRAGMA journal_mode=WAL;' + $NewSchema)
        $db = [BrowserTest.Sql]::Open($p)
        try {
            [BrowserTest.Sql]::Run($db, 'PRAGMA wal_autocheckpoint=0;' + (Get-Row 9 'C:\wal.exe' 'https://a.example/wal.exe'))
            $r = [PcCheck.Browsers]::Run((New-Context wal))
        }
        finally { [BrowserTest.Sql]::Close($db) }
        $r.Status | Should -Be 'ok' -Because ($r.Errors -join '; ')
        $r.Downloads.TargetPath | Should -Be 'C:\wal.exe'
    }
    It 'reads Firefox downloads and only the page they started from' {
        $sql = "CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url TEXT);CREATE TABLE moz_anno_attributes(id INTEGER PRIMARY KEY,name TEXT);" +
        "CREATE TABLE moz_annos(id INTEGER PRIMARY KEY,place_id INTEGER,anno_attribute_id INTEGER,content TEXT,dateAdded INTEGER,lastModified INTEGER);CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY,from_visit INTEGER,place_id INTEGER,visit_date INTEGER,visit_type INTEGER);" +
        "INSERT INTO moz_places VALUES(1,'https://a.example/f.exe'),(2,'https://unknowncheats.me/t'),(3,'https://private.example/browsing');INSERT INTO moz_anno_attributes VALUES(4,'downloads/destinationFileURI'),(5,'downloads/metaData');" +
        "INSERT INTO moz_annos VALUES(1,1,4,'file:///C:/dl/f%20x.exe',1705526400000000,0),(2,1,5,'{""state"":1,""deleted"":true,""endTime"":1705526460000,""fileSize"":77}',1705526400000000,0);" +
        "INSERT INTO moz_historyvisits VALUES(1,0,3,1,1),(2,1,2,2,1),(3,2,1,3,7);"
        $null = New-Db fox 'Roaming/zen/Profiles/q.default/places.sqlite' $sql
        $r = [PcCheck.Browsers]::Run((New-Context fox))
        $r.Status | Should -Be 'ok' -Because ($r.Errors -join '; ')
        $d = $r.Downloads[0]
        $d.Browser | Should -Be 'Zen'; $d.TargetPath | Should -Be 'C:\dl\f x.exe'; $d.Bytes | Should -Be 77; $d.State | Should -Be 'Complete, file deleted in the browser'
        $d.TimeUtc.ToString('s') | Should -Be '2024-01-17T21:21:00'; $d.Referrer | Should -Be 'https://unknowncheats.me/t'
        $d.Findings.RuleId | Should -Be 'URL_CHEAT_FORUM'
        ($r | ConvertTo-Json -Depth 8) | Should -Not -Match 'private\.example'
    }
    It 'adds from a kept snapshot only what the live history no longer has' {
        $null = New-Db snap 'Local/Google/Chrome/User Data/Default/History' ($NewSchema + (Get-Row 1 'C:\a.exe' 'https://a.example/a.exe'))
        $null = New-Db snap 'Local/Google/Chrome/User Data/Snapshots/119.0/Default/History' ($NewSchema + (Get-Row 1 'C:\a.exe' 'https://a.example/a.exe') + (Get-Row 2 'C:\gone.exe' 'https://a.example/gone.exe'))
        $r = [PcCheck.Browsers]::Run((New-Context snap))
        @($r.Downloads.TargetPath) | Should -Be @('C:\a.exe', 'C:\gone.exe')
        $r.Downloads[1].Profile | Should -Be 'Default (kept from version 119.0)'
    }
    It 'reports damaged, foreign and looping databases and still reads the others' {
        $null = New-Db bad 'Local/Google/Chrome/User Data/Default/History' ($NewSchema + (Get-Row 1 'C:\ok.exe' 'https://a.example/ok.exe'))
        $junk = "$TestDrive/bad/AppData/Local/Google/Chrome/User Data/Junk/History"; $null = New-Item -ItemType Directory (Split-Path $junk)
        [IO.File]::WriteAllBytes($junk, [byte[]](1..5000 | ForEach-Object { $_ % 251 }))
        $null = New-Db bad 'Local/Google/Chrome/User Data/Other/History' 'CREATE TABLE x(a);CREATE VIEW downloads AS WITH RECURSIVE c(id) AS (SELECT 1 UNION ALL SELECT id+1 FROM c) SELECT id FROM c;'
        $r = [PcCheck.Browsers]::Run((New-Context bad))
        $r.Status | Should -Be 'partial'
        $r.Errors.Count | Should -Be 2
        $r.Downloads.TargetPath | Should -Be 'C:\ok.exe'
        @($r.Tables[0].Rows | ForEach-Object { $_[6] } | Where-Object { $_ -eq 'read' }).Count | Should -Be 1
    }
    It 'stops a query that never ends' {
        $p = "$TestDrive/loop.db"; [BrowserTest.Sql]::Make($p, 'CREATE TABLE a(b)')
        $db = New-Object PcCheck.SqliteDb $p, ([Threading.CancellationToken]::None), 500
        try { { $db.Query('WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT count(*) AS n FROM c', 5, [Action[PcCheck.SqliteRow]] { }) } | Should -Throw '*too long*' }
        finally { $db.Dispose() }
    }
    It 'says so when cheats.json is missing, and honours the browser switch' {
        $c = New-Context none; $c.Rules.Clear()
        ([PcCheck.Browsers]::Run($c)).Errors[0] | Should -Match 'cheats\.json was not loaded'
        $c.ScanBrowsers = $false
        ([PcCheck.Browsers]::Run($c)).Status | Should -Be 'skipped'
    }
}
