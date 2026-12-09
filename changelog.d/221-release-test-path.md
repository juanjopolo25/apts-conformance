none

Internal test change: the release rehearsal tests put the interpreter that runs them first on the PATH of the script. On a CI runner the first python has no setuptools from Python 3.12 on, so nine of the tests failed there at the pip wheel step. See #221.
