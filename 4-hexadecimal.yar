rule HEXADECIMAL_EXAMPLE_RULE {
    meta:
        author = "Mohab Gabber"
        description = "Four ways to write byte patterns"
    strings:
        // Four exact bytes in this order.
        $h1 = { A1 B2 EE F0 }

        // A? matches A0 through AF. ?? matches any single byte.
        $h2 = { A? CC ?? D5 }

        // The second byte can be C7 or F3.
        $h3 = { A2 (C7 | F3) }

        // Skip one to three bytes between 00 and FF.
        // For example, D4 00 11 22 FF matches.
        $h4 = { D4 00 [1-3] FF }
    condition:
        any of them
}
