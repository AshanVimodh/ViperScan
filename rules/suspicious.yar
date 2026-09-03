rule Suspicious_Shell_Strings
{
    meta:
        description = "Common shell or interpreter strings"
    strings:
        $powershell = "powershell" nocase
        $cmd = "cmd.exe" nocase
        $bash = "/bin/bash"
        $sh = "/bin/sh"
    condition:
        any of them
}

rule Suspicious_Injection_APIs
{
    meta:
        description = "Common process injection API names"
    strings:
        $a = "CreateRemoteThread" nocase
        $b = "VirtualAlloc" nocase
        $c = "WriteProcessMemory" nocase
        $d = "NtCreateThreadEx" nocase
    condition:
        2 of them
}

rule Contains_URL
{
    meta:
        description = "HTTP or HTTPS URL"
    strings:
        $http = "http://" nocase
        $https = "https://" nocase
    condition:
        any of them
}
