// Run these rules on check-against-this.txt and inspect the matches with -s.
rule COUNT_AND_GROUP_EXAMPLE {
    strings:
        $greeting = "hello"
        $example = "Example Text"
        $extra = "good morning"
    condition:
        // #greeting counts occurrences. "2 of them" counts distinct strings
        // that matched, even if one string occurs several times.
        #greeting == 1 and 2 of them
}

rule SIZE_AND_OFFSET_EXAMPLE {
    strings:
        $greeting = "hello"
        $example = "Example Text"
    condition:
        // Offsets start at zero. "at" requires one offset. "in" lets the
        // match start anywhere in the given range.
        filesize < 1KB and $greeting at 0 and $example in (0..127)
}
