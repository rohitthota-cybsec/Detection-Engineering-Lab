rule suspicious_strings {
    strings:
        $a = "powershell -enc"
    condition:
        $a
}