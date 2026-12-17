# Windows test-tool compiler binding

The reference test helpers select PowerShell and icacls beneath the Windows system directory recorded at compilation. They reject an absent or non-absolute compiler binding. Later runtime environment changes do not select either executable. These source-shipped helpers are compiled on their execution host; this change does not alter the SDK API or its executable discovery.

The exact helper source passed Windows GNU target metadata compilation with Rust 1.98.1 in the native-binding and absent-binding cases, with warnings denied. The absent-binding case remains a runtime error. The receipt is a type-check result, not Windows runtime qualification. Native Windows and CodeQL results belong to the next CI source.
