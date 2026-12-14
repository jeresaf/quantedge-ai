"""Run the foundation suite and fail on unclosed SQLite ResourceWarnings."""
import gc
import sys
import unittest
import warnings

def sqlite_leaks(records):
    return [str(w.message) for w in records
            if issubclass(w.category,ResourceWarning)
            and "unclosed database" in str(w.message)
            and "sqlite3.Connection" in str(w.message)]

def main():
    # Recording rather than promoting warnings to exceptions matters: warnings
    # in a connection destructor otherwise become ignored unraisable exceptions.
    with warnings.catch_warnings(record=True) as records:
        warnings.simplefilter("always",ResourceWarning)
        suite=unittest.defaultTestLoader.discover("tests")
        result=unittest.TextTestRunner(verbosity=2).run(suite)
        del suite
        gc.collect()
    leaks=sqlite_leaks(records)
    for record in records:
        print(warnings.formatwarning(record.message,record.category,record.filename,
                                     record.lineno,record.line),file=sys.stderr,end="")
    print(f"SQLite unclosed connection warnings: {len(leaks)}")
    return 0 if result.wasSuccessful() and not leaks else 1

if __name__=="__main__":
    sys.exit(main())
