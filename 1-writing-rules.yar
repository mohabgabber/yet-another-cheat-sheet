import "pe"

// A rule matches whenever its condition evaluates to true.
rule STRUCTURE_OF_RULE {
    meta:
        // Metadata documents the rule. It does not affect matching.
        author = "Mohab Gabber"
        description = "Just an example of a basic rule"
    strings:
        // $a names the bytes YARA will look for in the scanned file.
        $a = "Example Text"
    condition:
        // With one string, "any of them" has the same effect as writing $a.
        any of them
}

// The meta section is optional. This rule only asks whether "hello" appears.
rule NO_META_RULE {
    strings:
        $a = "hello"
    condition:
        $a
}

// The strings section is optional too. This condition uses the PE module.
rule NO_META_STRINGS_RULE {
    condition:
        pe.is_pe
}
