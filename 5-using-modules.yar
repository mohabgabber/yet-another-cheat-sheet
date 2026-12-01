import "pe"
import "elf"

// Import a module once at the top. Its fields describe the file being scanned.
rule PE_MODULES_EXAMPLE_RULE {
    meta:
        author = "Mohab Gabber"
        description = "Recognizes Windows Portable Executable files"
    condition:
        // Read the is_pe field directly. A module function such as is_dll()
        // takes parentheses.
        pe.is_pe
}

rule ELF_MODULES_EXAMPLE_RULE {
    meta:
        author = "Mohab Gabber"
        description = "Recognizes files with a readable ELF type"
    condition:
        // ELF type is a number, so check whether the module could read it.
        // For a specific type, compare it directly, e.g. elf.type == elf.ET_REL.
        defined elf.type
}
