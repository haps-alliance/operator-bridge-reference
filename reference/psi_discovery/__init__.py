"""Reference implementation of HATM PSI v1.0.

The specification is `spec/discovery/HATM_PSI_SPEC_v1.0.md`. Where this code and
that document disagree, the document wins and the disagreement is a defect to
report — this implementation is the interop target and the vector generator, not
the definition. Every primitive it rests on is defined by an RFC.
"""

# The release this package belongs to (its tag is `v` + this value).
__version__ = "1.0.0"

# What implementations speak; it changes only on a breaking change.
WIRE_VERSION = "1.0"
