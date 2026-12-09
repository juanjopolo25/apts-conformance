none

Internal test change: the MR-002 stand-in reads JSON with a fixed nesting limit of 1 000 levels, and the tests of the nesting limits in HO-007, MR-002, MR-010, SE-001 and the trace checks stop assuming the depth where an interpreter gives up. They failed on Python 3.13, which follows far more levels than 3.11. The verdicts of the toolkit do not change. See #221.
