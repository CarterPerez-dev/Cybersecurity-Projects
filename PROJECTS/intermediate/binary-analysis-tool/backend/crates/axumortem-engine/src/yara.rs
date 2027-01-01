// ©AngelaMos | 2026
// yara.rs
//
// YARA rule scanner with builtin detection rules
//
// Embeds 14 YARA rules as a compile-time constant covering UPX packing, anti-debugging (Windows and
// Linux), process injection, keylogger APIs, crypto mining, Windows and Linux persistence
// mechanisms, network backdoors, ransomware indicators, shellcode patterns (NOP sleds, egg
// hunters), obfuscation (XOR loops, base64 alphabet), C2 endpoint paths, and credential file
// access. Text that a person wrote is matched in UTF-16 too, and in any case except for C2 paths
// and wallets. API names are matched as they are spelled in a symbol table, and Linux paths as they
// are on disk. The word decrypt alone is in many programs, so the $ransom patterns ask for what a
// note says around it. The space behind "send)" keeps "pay" from matching "decrypted payload". The
// byte patterns are long enough not to occur by chance: a NOP sled is longer than the padding in
// front of a 64-byte boundary, and $xor_loop is an XOR of a byte in memory with a constant, a step
// of one, up to four bytes for a comparison, and a short jump back. YaraScanner wraps a compiled
// yara_x::Rules instance. new() compiles only the builtin ruleset; with_custom_rules() also loads
// .yar/.yara files from a directory. scan() executes against binary data and returns YaraMatch
// structs containing rule name, tags, metadata (description/category/severity), and matched string
// identifiers with counts. Unit tests verify what the rules match, down to the exact list of rules,
// and that ordinary files, words, and code match nothing. Only the keylogger, credential access,
// and both Linux rules have no test.
//
// Connects to:
//   error.rs - EngineError::Yara for compilation/scan failures

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::EngineError;

const BUILTIN_RULES: &str = r#"
rule suspicious_upx_packed {
    meta:
        description = "Detects UPX packed binaries"
        category = "packer"
        severity = "medium"
    strings:
        $upx0 = "UPX0"
        $upx1 = "UPX1"
        $upx_magic = { 55 50 58 21 }
    condition:
        ($upx0 and $upx1) or $upx_magic
}

rule suspicious_anti_debug {
    meta:
        description = "Detects common anti-debugging techniques"
        category = "evasion"
        severity = "high"
    strings:
        $api1 = "IsDebuggerPresent"
        $api2 = "CheckRemoteDebuggerPresent"
        $api3 = "NtQueryInformationProcess"
        $api4 = "OutputDebugString"
        $int2d = { (31 | 33) C0 CD 2D }
    condition:
        2 of ($api*) or $int2d
}

rule suspicious_process_injection {
    meta:
        description = "Detects potential process injection capabilities"
        category = "injection"
        severity = "critical"
    strings:
        $api1 = "VirtualAllocEx"
        $api2 = "WriteProcessMemory"
        $api3 = "CreateRemoteThread"
        $api4 = "NtUnmapViewOfSection"
    condition:
        ($api1 and $api2 and $api3) or ($api4 and $api2)
}

rule suspicious_keylogger {
    meta:
        description = "Detects potential keylogger behavior"
        category = "spyware"
        severity = "high"
    strings:
        $api1 = "GetAsyncKeyState"
        $api2 = "SetWindowsHookEx"
        $api3 = "GetKeyState"
        $api4 = "GetKeyboardState"
    condition:
        2 of them
}

rule suspicious_crypto_mining {
    meta:
        description = "Detects cryptocurrency mining indicators"
        category = "miner"
        severity = "medium"
    strings:
        $pool1 = "stratum+tcp://" ascii wide nocase
        $pool2 = "stratum+ssl://" ascii wide nocase
        $algo1 = "cryptonight" ascii wide nocase fullword
        $algo2 = "randomx" ascii wide nocase fullword
        $algo3 = "ethash" ascii wide nocase fullword
        $wallet = /[13][a-km-zA-HJ-NP-Z1-9]{25,34}/ ascii wide
    condition:
        any of ($pool*) or (any of ($algo*) and $wallet)
}

rule suspicious_persistence {
    meta:
        description = "Detects Windows persistence mechanisms"
        category = "persistence"
        severity = "high"
    strings:
        $reg1 = "CurrentVersion\\Run" ascii wide nocase
        $reg2 = "CurrentVersion\\RunOnce" ascii wide nocase
        $svc1 = "CreateServiceA"
        $svc2 = "CreateServiceW"
        $task = "schtasks" ascii wide nocase
    condition:
        any of them
}

rule suspicious_network_backdoor {
    meta:
        description = "Detects potential backdoor network behavior"
        category = "backdoor"
        severity = "critical"
    strings:
        $bind = "bind" fullword
        $listen = "listen" fullword
        $accept1 = "accept" fullword
        $accept2 = "accept4" fullword
        $shell1 = "cmd.exe" ascii wide nocase
        $shell2 = "/bin/sh"
        $shell3 = "/bin/bash"
    condition:
        $bind and $listen and any of ($accept*) and any of ($shell*)
}

rule suspicious_ransomware {
    meta:
        description = "Detects potential ransomware indicators"
        category = "ransomware"
        severity = "critical"
    strings:
        $ext1 = ".encrypted" ascii wide nocase
        $ext2 = ".locked" ascii wide nocase
        $ext3 = ".crypto" ascii wide nocase
        $ransom1 = /(files|data|documents) (are|were|have been) ([a-z]{1,9} )?(encrypted|locked)/ ascii wide nocase
        $ransom2 = "bitcoin" ascii wide nocase
        $ransom3 = /decrypt[a-z]{0,5} ([a-z]{1,9} ){0,3}(files|your)/ ascii wide nocase
        $ransom4 = /(buy|pay|payment|purchase) [a-z ]{0,20}decrypt/ ascii wide nocase
        $ransom5 = /decrypt[a-z0-9 ,]{0,30} (for free|(buy|pay|purchase|send) )/ ascii wide nocase
        $ransom6 = /(how[_ -]to|help)[_ -]decrypt/ ascii wide nocase
        $crypto1 = "CryptEncrypt"
        $crypto2 = "CryptGenKey"
    condition:
        (any of ($ext*) and any of ($ransom*)) or
        (any of ($crypto*) and any of ($ransom*))
}

rule suspicious_shellcode {
    meta:
        description = "Detects potential shellcode patterns"
        category = "shellcode"
        severity = "high"
    strings:
        $nop_sled = /\x90{64}/
        $egg_hunter1 = { 66 81 CA FF 0F }
    condition:
        any of them
}

rule suspicious_obfuscation {
    meta:
        description = "Detects common obfuscation patterns"
        category = "obfuscation"
        severity = "medium"
    strings:
        $xor_loop = {
            80 ((30|31|32|33|36|37) ?? | 34 ?? ??)
            (4? | 4? FF C? | 4? 83 C? 01 | 4? 8D ?? 01 | FF C? | 83 C? 01 | 8D ?? 01)
            [0-4] (72 | 75 | 7C | E2) F?
        }
        $decode_base64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    condition:
        any of them
}

rule suspicious_linux_anti_debug {
    meta:
        description = "Detects Linux anti-debugging via /proc inspection"
        category = "evasion"
        severity = "high"
    strings:
        $tracer = "TracerPid"
        $proc_status = "/proc/self/status"
        $proc_maps = "/proc/self/maps"
    condition:
        $tracer or ($proc_status and $proc_maps)
}

rule suspicious_linux_persistence {
    meta:
        description = "Detects Linux persistence mechanisms"
        category = "persistence"
        severity = "high"
    strings:
        $cron1 = "/etc/cron"
        $cron2 = "crontab"
        $init = "/etc/init.d/"
        $systemd = "/etc/systemd/"
        $bashrc = ".bashrc"
        $profile = ".bash_profile"
        $rc_local = "/etc/rc.local"
        $xdg_autostart = ".config/autostart"
    condition:
        2 of them
}

rule suspicious_c2_endpoints {
    meta:
        description = "Detects common C2 server endpoint paths"
        category = "c2"
        severity = "high"
    strings:
        $gate = "/gate.php" ascii wide
        $beacon = "/beacon" ascii wide
        $callback = "/callback" ascii wide
        $checkin = "/checkin" ascii wide
        $exfil = "/exfil" ascii wide
        $panel = "/panel/" ascii wide
        $command = "/command" ascii wide
        $bot = "/bot/" ascii wide
        $upload_php = "/upload.php" ascii wide
    condition:
        2 of them
}

rule suspicious_credential_access {
    meta:
        description = "Detects credential file access patterns"
        category = "credential-access"
        severity = "high"
    strings:
        $passwd = "/etc/passwd"
        $shadow = "/etc/shadow"
        $ssh_key = ".ssh/id_rsa"
        $ssh_key2 = ".ssh/authorized_keys"
        $kerberos = "/etc/krb5.conf"
        $gnupg = ".gnupg/"
    condition:
        $shadow or ($passwd and any of ($ssh*, $kerberos, $gnupg))
}
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YaraMatch {
    pub rule_name: String,
    pub tags: Vec<String>,
    pub metadata: YaraMetadata,
    pub matched_strings: Vec<YaraStringMatch>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YaraMetadata {
    pub description: Option<String>,
    pub category: Option<String>,
    pub severity: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YaraStringMatch {
    pub identifier: String,
    pub match_count: usize,
}

pub struct YaraScanner {
    rules: yara_x::Rules,
}

impl YaraScanner {
    pub fn new() -> Result<Self, EngineError> {
        let mut compiler = yara_x::Compiler::new();
        compiler
            .add_source(BUILTIN_RULES)
            .map_err(|e| EngineError::Yara(e.to_string()))?;

        Ok(Self {
            rules: compiler.build(),
        })
    }

    pub fn with_custom_rules(rules_dir: &Path) -> Result<Self, EngineError> {
        let mut compiler = yara_x::Compiler::new();
        compiler
            .add_source(BUILTIN_RULES)
            .map_err(|e| EngineError::Yara(e.to_string()))?;

        if rules_dir.is_dir() {
            for entry in std::fs::read_dir(rules_dir)
                .map_err(|e| EngineError::Yara(format!("failed to read rules dir: {e}")))?
            {
                let entry =
                    entry.map_err(|e| EngineError::Yara(format!("dir entry error: {e}")))?;
                let path = entry.path();
                if path
                    .extension()
                    .is_some_and(|ext| ext == "yar" || ext == "yara")
                {
                    let source = std::fs::read_to_string(&path).map_err(|e| {
                        EngineError::Yara(format!("failed to read {}: {e}", path.display()))
                    })?;
                    compiler.add_source(source.as_str()).map_err(|e| {
                        EngineError::Yara(format!("compile error in {}: {e}", path.display()))
                    })?;
                }
            }
        }

        Ok(Self {
            rules: compiler.build(),
        })
    }

    pub fn scan(&self, data: &[u8]) -> Result<Vec<YaraMatch>, EngineError> {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        let results = scanner
            .scan(data)
            .map_err(|e| EngineError::Yara(e.to_string()))?;

        let mut matches = Vec::new();
        for rule in results.matching_rules() {
            let tags: Vec<String> = rule.tags().map(|t| t.identifier().to_string()).collect();

            let mut description = None;
            let mut category = None;
            let mut severity = None;
            for (key, value) in rule.metadata() {
                match key {
                    "description" => {
                        if let yara_x::MetaValue::String(s) = value {
                            description = Some(s.to_string());
                        }
                    }
                    "category" => {
                        if let yara_x::MetaValue::String(s) = value {
                            category = Some(s.to_string());
                        }
                    }
                    "severity" => {
                        if let yara_x::MetaValue::String(s) = value {
                            severity = Some(s.to_string());
                        }
                    }
                    _ => {}
                }
            }

            let mut matched_strings = Vec::new();
            for pattern in rule.patterns() {
                let id = pattern.identifier().to_string();
                let count = pattern.matches().count();
                if count > 0 {
                    matched_strings.push(YaraStringMatch {
                        identifier: id,
                        match_count: count,
                    });
                }
            }

            matches.push(YaraMatch {
                rule_name: rule.identifier().to_string(),
                tags,
                metadata: YaraMetadata {
                    description,
                    category,
                    severity,
                },
                matched_strings,
            });
        }

        Ok(matches)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use super::*;

    const BUILTIN_RULE_COUNT: usize = 14;
    const NO_RULE: [&str; 0] = [];

    fn load_fixture(name: &str) -> Vec<u8> {
        let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"),);
        std::fs::read(&path).unwrap_or_else(|e| panic!("fixture {path}: {e}"))
    }

    fn matching_rules(data: &[u8]) -> Vec<String> {
        static SCANNER: LazyLock<YaraScanner> = LazyLock::new(|| YaraScanner::new().unwrap());
        let matches = SCANNER.scan(data).unwrap();
        matches.into_iter().map(|m| m.rule_name).collect()
    }

    fn utf16le(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn in_every_writing(text: &str) -> [Vec<u8>; 3] {
        [
            text.as_bytes().to_vec(),
            text.to_ascii_uppercase().into_bytes(),
            utf16le(text),
        ]
    }

    #[test]
    fn builtin_rules_compile() {
        let scanner = YaraScanner::new().unwrap();
        assert_eq!(scanner.rules.iter().count(), BUILTIN_RULE_COUNT);
    }

    #[test]
    fn detects_upx_signature() {
        let mut data = vec![0u8; 512];
        let upx0 = b"UPX0";
        let upx1 = b"UPX1";
        data[0x100..0x104].copy_from_slice(upx0);
        data[0x140..0x144].copy_from_slice(upx1);

        let result = YaraScanner::new().unwrap().scan(&data).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].rule_name, "suspicious_upx_packed");
        assert_eq!(result[0].metadata.category.as_deref(), Some("packer"));
    }

    #[test]
    fn detects_process_injection() {
        let mut data = Vec::new();
        data.extend_from_slice(b"\x00\x00VirtualAllocEx\x00\x00");
        data.extend_from_slice(b"\x00\x00WriteProcessMemory\x00\x00");
        data.extend_from_slice(b"\x00\x00CreateRemoteThread\x00\x00");
        data.extend_from_slice(&[0u8; 256]);

        assert_eq!(matching_rules(&data), ["suspicious_process_injection"]);
    }

    #[test]
    fn ordinary_data_matches_no_rule() {
        let text = b"Hello, this is perfectly normal text content with nothing suspicious at all.";
        assert_eq!(matching_rules(text), NO_RULE);
        for fixture in ["hello_elf", "exports.dll", "macho_dyld_info"] {
            assert_eq!(matching_rules(&load_fixture(fixture)), NO_RULE, "{fixture}");
        }
    }

    #[test]
    fn packed_elf_matches_only_the_packer_rule() {
        assert_eq!(
            matching_rules(&load_fixture("hello_elf_upx")),
            ["suspicious_upx_packed"]
        );
    }

    #[test]
    fn text_is_found_in_any_case_and_in_utf16() {
        for (rule, text) in [
            (
                "suspicious_persistence",
                "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            ),
            ("suspicious_persistence", "schtasks /create /sc onlogon"),
            (
                "suspicious_crypto_mining",
                "stratum+tcp://pool.example:3333",
            ),
            (
                "suspicious_crypto_mining",
                "stratum+ssl://pool.example:3333",
            ),
        ] {
            for data in in_every_writing(text) {
                assert_eq!(matching_rules(&data), [rule], "{text}");
            }
        }
    }

    #[test]
    fn two_c2_endpoints_are_found_in_utf16_as_well() {
        for (first, second) in [
            ("/gate.php", "/checkin"),
            ("/beacon", "/callback"),
            ("/exfil", "/command"),
            ("/panel/", "/bot/"),
            ("/upload.php", "/gate.php"),
        ] {
            let text = format!("{first}\0{second}");
            for data in [text.as_bytes().to_vec(), utf16le(&text)] {
                assert_eq!(matching_rules(&data), ["suspicious_c2_endpoints"], "{text}");
            }
            assert_eq!(matching_rules(first.as_bytes()), NO_RULE, "{first}");
        }
    }

    #[test]
    fn listener_with_a_shell_needs_the_exact_symbol_names() {
        let symbols = b"\0bind\0listen\0accept\0".to_vec();
        for shell in [b"/bin/sh".to_vec(), b"CMD.EXE".to_vec(), utf16le("cmd.exe")] {
            assert_eq!(
                matching_rules(&[symbols.clone(), shell].concat()),
                ["suspicious_network_backdoor"]
            );
        }
        for (text, rules) in [
            ("bind\0listen\0accept4\0/bin/sh", 1),
            ("_bind\0_listen\0_accept\0/bin/sh", 1),
            ("bindtextdomain\0listeners\0acceptable\0/bin/sh", 0),
        ] {
            assert_eq!(matching_rules(text.as_bytes()).len(), rules, "{text}");
        }
    }

    #[test]
    fn ransom_note_is_recognized_in_its_usual_wordings() {
        for note in [
            "Your files have been encrypted",
            "All documents were already locked",
            "Send Bitcoin to this address",
            "Decryption of all your documents",
            "You can decrypt some files",
            "Buy the decryption key",
            "Send the payment to decrypt",
            "You can decrypt one file for free",
            "To decrypt the data, send 0.5 BTC to this address",
            "how_to_decrypt.txt",
            "HOW TO DECRYPT",
            "HELP-DECRYPT.html",
        ] {
            assert_eq!(matching_rules(note.as_bytes()), NO_RULE, "{note}");
            for data in in_every_writing(&format!("{note}\0readme.locked")) {
                assert_eq!(matching_rules(&data), ["suspicious_ransomware"], "{note}");
            }
        }
    }

    #[test]
    fn ransom_note_counts_next_to_an_extension_or_an_encryption_api() {
        const NOTE: &str = "send payment to decrypt";
        for extension in [".encrypted", ".locked", ".crypto"] {
            for data in in_every_writing(&format!("{NOTE}\0report{extension}")) {
                assert_eq!(
                    matching_rules(&data),
                    ["suspicious_ransomware"],
                    "{extension}"
                );
            }
        }
        for api in ["CryptEncrypt", "CryptGenKey"] {
            let text = format!("{NOTE}\0{api}");
            assert_eq!(
                matching_rules(text.as_bytes()),
                ["suspicious_ransomware"],
                "{api}"
            );
        }
    }

    #[test]
    fn words_of_ordinary_programs_are_no_ransom_note() {
        for text in [
            "*tls.encryptedExtensionsMsg\0*rand.lockedSource\0failed to decrypt",
            "*tls.encryptedExtensionsMsg\0cannot decrypt the file\0decrypted payload",
            "EAP.encrypted\0get master key for decryption\0decrypt the data",
            "type:.eq.crypto/sha1.digest\0unable to decrypt certificate",
            "System.Security.Cryptography\0CreateDecryptor\0Decrypt",
            "CryptEncrypt\0CryptDecrypt\0CryptGenKey",
        ] {
            assert_eq!(matching_rules(text.as_bytes()), NO_RULE, "{text}");
        }
    }

    #[test]
    fn mining_algorithm_is_a_whole_word_next_to_a_wallet() {
        const WALLET: &str = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT";
        for algorithm in ["randomx", "RandomX", "CryptoNight-Lite", "Ethash"] {
            let config = format!("algo={algorithm}\0{WALLET}");
            assert_eq!(
                matching_rules(config.as_bytes()),
                ["suspicious_crypto_mining"],
                "{algorithm}"
            );
        }
        for word in ["GetHashCode", "gethash", "randomXOffset"] {
            let text = format!("{word}\0{WALLET}");
            assert_eq!(matching_rules(text.as_bytes()), NO_RULE, "{word}");
        }
    }

    #[test]
    fn nop_sled_is_longer_than_alignment_padding() {
        const LONGEST_PADDING: usize = 63;
        let padding = [0x90; LONGEST_PADDING];
        let sled = [0x90; LONGEST_PADDING + 1];

        assert_eq!(matching_rules(&padding), NO_RULE);
        assert_eq!(matching_rules(&sled), ["suspicious_shellcode"]);
    }

    #[test]
    fn code_patterns_match_their_technique_and_no_shorter_sequence() {
        const INT_2D_CHECK: &[u8] = &[0x33, 0xC0, 0xCD, 0x2D, 0x40, 0x74, 0x05];
        const EGG_HUNTER: &[u8] = &[0x66, 0x81, 0xCA, 0xFF, 0x0F, 0x42, 0x52];
        assert_eq!(matching_rules(INT_2D_CHECK), ["suspicious_anti_debug"]);
        assert_eq!(matching_rules(EGG_HUNTER), ["suspicious_shellcode"]);
        for chance_match in [&[0xCD, 0x2D][..], &[0x94, 0xC3]] {
            assert_eq!(matching_rules(chance_match), NO_RULE);
        }
    }

    #[test]
    fn loop_that_xors_bytes_with_a_constant_is_obfuscation() {
        for decoder in [
            &[
                0x80, 0x30, 0xAA, 0x48, 0x83, 0xC0, 0x01, 0x48, 0x39, 0xF8, 0x75, 0xF4,
            ][..],
            &[
                0x80, 0x34, 0x07, 0x55, 0x48, 0xFF, 0xC0, 0x48, 0x39, 0xC6, 0x75, 0xF4,
            ],
            &[0x80, 0x34, 0x11, 0x55, 0x42, 0x39, 0xD0, 0x75, 0xF7],
            &[0x80, 0x31, 0x7F, 0x41, 0x4E, 0x75, 0xF9],
            &[
                0x80, 0x30, 0x55, 0x48, 0x8D, 0x40, 0x01, 0x48, 0x83, 0xEA, 0x01, 0x75, 0xF3,
            ],
            &[0x80, 0x34, 0x08, 0x55, 0x40, 0x3B, 0xC2, 0x72, 0xF7],
            &[0x80, 0x36, 0xAA, 0x46, 0xE2, 0xFA],
        ] {
            assert_eq!(
                matching_rules(decoder),
                ["suspicious_obfuscation"],
                "{decoder:02x?}"
            );
        }
    }

    #[test]
    fn comparing_characters_is_not_an_xor_loop() {
        const SKIP_DASH_OR_SLASH: &[u8] = &[0x80, 0x38, 0x2D, 0x74, 0x05, 0x80, 0x38, 0x2F];
        const COUNT_SPACES: &[u8] = &[
            0x80, 0x38, 0x20, 0x48, 0xFF, 0xC0, 0x48, 0x39, 0xC6, 0x75, 0xF4,
        ];
        for code in [SKIP_DASH_OR_SLASH, COUNT_SPACES] {
            assert_eq!(matching_rules(code), NO_RULE, "{code:02x?}");
        }
    }
}
