rule STRING_MODIFIERS {
    strings:
        $a = "HELLo" nocase // Matches case variants such as "HeLLo".

        // "ascii" is the default. Combine it with "wide" to search both
        // normal bytes and the same bytes with a zero after each character.
        $b = "good morning" ascii wide
        $c = "good night" xor // Tries all one-byte XOR keys, including zero.

        // base64 searches encoded text, accounting for its position in the
        // original byte stream. base64wide also widens the encoded pattern.
        $d = "base64" base64
        $e = "the wide base64" base64wide

        // Matches "report" in "a report." and skips "reporting".
        $f = "report" fullword

        // This string can satisfy the condition but stays out of -s output.
        $g = "private" private
    condition:
        any of them
}
