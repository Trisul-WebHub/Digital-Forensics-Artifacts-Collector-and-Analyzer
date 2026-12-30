"""Drop-in for python-evtx's Evtx class, backed by the much faster 'evtx' package. Falls back to python-evtx when it is missing."""
import re
try:
    from evtx import PyEvtxParser
except ImportError:
    from Evtx.Evtx import Evtx
else:
    _TIME = re.compile(r'(SystemTime=")(\d{4}-\d\d-\d\d)T([\d:.]+)Z"')

    class _Record:
        def __init__(self, xml): self._xml = _TIME.sub(r'\1\2 \3+00:00"', xml, count=1)     # same time format as python-evtx
        def xml(self): return self._xml

    class Evtx:
        def __init__(self, path): self.path = str(path)
        def __enter__(self): return self
        def __exit__(self, *_): return False
        def records(self):
            it = PyEvtxParser(self.path, number_of_threads=1).records()
            while True:
                try: r = next(it)
                except StopIteration: return
                except (RuntimeError, OSError, ValueError): continue          # one damaged record; the parser moves on
                yield _Record(r["data"])
