rule REGULAR_EXPRESSION_EXAMPLE_RULE {
    meta:
        author = "Mohab Gabber"
        description = "A broad regular expression for comparison"
    strings:
        // /i ignores case. This looks for M followed by five letters or digits.
        // It also matches "Mohabd" in check-against-this.txt.
        $a = /M[A-Z0-9]{5}/i
    condition:
        $a
}

rule REGEX_WITH_LITERAL_PREFIX {
    strings:
        // A specific literal prefix narrows the search. This matches LAB-042.
        $id = /LAB-[0-9]{3}/ fullword
    condition:
        $id
}
