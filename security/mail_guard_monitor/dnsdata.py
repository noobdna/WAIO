"""DNS data sources for evaluation. OFFLINE BY DEFAULT.

StaticResolver answers from a JSON snapshot:
  {"txt": {"name": ["record", ...]}, "a": {...}, "aaaa": {...},
   "mx": {"name": [[pref, "host"], ...]}, "_meta": {...}}
A name absent from a table is NXDOMAIN/no-data (returns []).
`fail` entries simulate a temporary DNS error: {"fail": ["name", ...]}.

No live resolver is provided here on purpose: live lookups are a
separate, explicitly approved collection step (see dnswatch.collect_dig),
whose output is a snapshot this class can read.
"""

import json


class DNSTempError(Exception):
    pass


class StaticResolver:
    def __init__(self, data):
        self.data = data or {}
        self.fail = {n.lower().rstrip(".") for n in self.data.get("fail", [])}
        self.queries = 0

    @classmethod
    def from_file(cls, path):
        with open(path, encoding="utf-8") as fh:
            return cls(json.load(fh))

    def _get(self, table, name):
        self.queries += 1
        name = name.lower().rstrip(".")
        if name in self.fail:
            raise DNSTempError(name)
        return list(self.data.get(table, {}).get(name, []))

    def txt(self, name):
        return self._get("txt", name)

    def a(self, name):
        return self._get("a", name)

    def aaaa(self, name):
        return self._get("aaaa", name)

    def mx(self, name):
        return [tuple(x) for x in self._get("mx", name)]


class NoResolver:
    """Every lookup is a temporary error -> results are 'temperror'."""
    queries = 0

    def txt(self, name):
        raise DNSTempError("no resolver configured")

    a = aaaa = mx = txt
