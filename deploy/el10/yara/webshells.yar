/*
 * UltraPanel curated high-signal web-shell, dropper, and backdoor YARA rules.
 * Designed for low false-positive scanning of multi-tenant PHP/JS/WordPress sites.
 */

rule UltraPanel_PHP_Obfuscated_Eval_Superglobal
{
    meta:
        description = "PHP eval/assert executing decoded or request-supplied input"
        severity = "high"
    strings:
        $eval_b64 = /\b(eval|assert)\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(/ nocase
        $eval_req = /\b(eval|assert)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE|SERVER)\s*\[/ nocase
        $create_fn = /\bcreate_function\s*\([^)]*base64_decode/ nocase
    condition:
        filesize < 5MB and any of them
}

rule UltraPanel_PHP_Command_Exec_Superglobal
{
    meta:
        description = "PHP command execution primitive driven directly by HTTP superglobals"
        severity = "critical"
    strings:
        $cmd = /\b(system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*(\$_(POST|GET|REQUEST|COOKIE|SERVER)|base64_decode\s*\()/ nocase
    condition:
        filesize < 5MB and $cmd
}

rule UltraPanel_PHP_MultiStage_Obfuscator
{
    meta:
        description = "Chained gzinflate/base64_decode/str_rot13 PHP dropper"
        severity = "high"
    strings:
        $chain1 = "gzinflate(base64_decode(" nocase
        $chain2 = "gzinflate(str_rot13(base64_decode(" nocase
        $chain3 = "gzuncompress(base64_decode(" nocase
        $chain4 = "eval(gzinflate(" nocase
        $chain5 = "preg_replace(\"/.*/e\"" nocase
        $chain6 = "preg_replace('/.*/e'" nocase
    condition:
        filesize < 5MB and any of them
}

rule UltraPanel_PHP_Known_Webshell_Markers
{
    meta:
        description = "Known web-shell family identifiers (WSO, c99, r57, FilesMan, Alfa, B374k)"
        severity = "critical"
    strings:
        $s1 = "FilesMan" ascii
        $s2 = "c99shell" nocase ascii
        $s3 = "r57shell" nocase ascii
        $s4 = "wso_version" nocase ascii
        $s5 = "b374k" nocase ascii
        $s6 = "ALFA_DATA" ascii
        $s7 = "WebShellOrb" nocase ascii
        $s8 = "indoxploit" nocase ascii
    condition:
        filesize < 5MB and 2 of them
}

rule UltraPanel_PHP_Uploader_Backdoor
{
    meta:
        description = "Suspicious unauthenticated PHP file-write backdoor using raw request input"
        severity = "high"
    strings:
        $put = /\bfile_put_contents\s*\(\s*\$_(POST|GET|REQUEST)\s*\[/ nocase
        $move = /\bmove_uploaded_file\s*\(\s*\$_FILES\[[^\]]+\]\s*\[\s*['"]tmp_name['"]\s*\]\s*,\s*\$_(POST|GET|REQUEST)\s*\[/ nocase
    condition:
        filesize < 2MB and any of them
}

rule UltraPanel_JS_Suspicious_Skimmer_Dropper
{
    meta:
        description = "Common heavily obfuscated JS card-skimmer or redirect dropper indicators"
        severity = "medium"
    strings:
        $eval_hex = /eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[rd]\s*\)/ ascii
        $atob_inj = /document\.write\s*\(\s*atob\s*\(/ nocase ascii
        $card_re = /(cc_number|cardnumber|cvv|billing_card)/ nocase ascii
        $exfil = /(XMLHttpRequest|fetch|sendBeacon)/ ascii
    condition:
        filesize < 2MB and ($atob_inj or ($eval_hex and $card_re and $exfil))
}
