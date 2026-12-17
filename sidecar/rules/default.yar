rule CTF_Flag_Format {
    meta:
        description = "Common CTF flag format"
        severity = "high"
    strings:
        $flag = /(flag|ctf)\{[^\r\n}]{1,160}\}/ nocase ascii wide
    condition:
        any of them
}

rule Private_Key_Material {
    meta:
        description = "PEM private key header"
        severity = "critical"
    strings:
        $pk = /-----BEGIN (RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----/ ascii
    condition:
        any of them
}

rule Suspicious_PowerShell_Download {
    meta:
        description = "PowerShell encoded command or download cradle indicators"
        severity = "medium"
    strings:
        $ps = "powershell" nocase ascii wide
        $enc = "-enc" nocase ascii wide
        $iex = "IEX" nocase ascii wide
        $download = "DownloadString" nocase ascii wide
    condition:
        $ps and 1 of ($enc,$iex,$download)
}

rule Common_Webshell_Indicators {
    meta:
        description = "Common webshell execution and upload indicators"
        severity = "medium"
    strings:
        $eval = "eval(" nocase ascii
        $assert = "assert(" nocase ascii
        $system = "system($_" nocase ascii
        $shell_exec = "shell_exec" nocase ascii
        $passthru = "passthru" nocase ascii
    condition:
        2 of them
}
