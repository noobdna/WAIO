import unittest
from pathlib import Path

from giw.registry import RegistryError, SourceRegistry

SEED_PATH = Path(__file__).resolve().parents[2] / "giw" / "config" / "sources_jp.json"


class TestSourceRegistry(unittest.TestCase):
    def test_loads_seed_file_without_error(self):
        registry = SourceRegistry.load((SEED_PATH,))
        sources = registry.all()
        self.assertGreater(len(sources), 0)

    def test_seed_file_entries_are_https_only(self):
        registry = SourceRegistry.load((SEED_PATH,))
        for source in registry.all():
            self.assertTrue(source.url.startswith("https://"), source.url)

    def test_get_known_source(self):
        registry = SourceRegistry.load((SEED_PATH,))
        source = registry.get("jp-jpcert")
        self.assertIsNotNone(source)
        self.assertEqual(source.kind, "jpcert")

    def test_get_unknown_source_returns_none(self):
        registry = SourceRegistry.load((SEED_PATH,))
        self.assertIsNone(registry.get("does-not-exist"))

    def test_is_host_allowed(self):
        registry = SourceRegistry.load((SEED_PATH,))
        self.assertTrue(registry.is_host_allowed("www.jpcert.or.jp"))
        self.assertFalse(registry.is_host_allowed("evil.example.com"))

    def test_rejects_non_https_url(self, tmp_path=None):
        import json
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            bad_path = Path(d) / "bad.json"
            bad_path.write_text(
                json.dumps(
                    {
                        "sources": [
                            {
                                "source_id": "bad",
                                "name": "Bad",
                                "url": "http://insecure.example.com/",
                                "kind": "ipa",
                                "region": "jp-national",
                                "reliability": 0.5,
                            }
                        ]
                    }
                )
            )
            with self.assertRaises(RegistryError):
                SourceRegistry.load((bad_path,))

    def test_rejects_bad_reliability_range(self):
        import json
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            bad_path = Path(d) / "bad.json"
            bad_path.write_text(
                json.dumps(
                    {
                        "sources": [
                            {
                                "source_id": "bad",
                                "name": "Bad",
                                "url": "https://example.com/",
                                "kind": "ipa",
                                "region": "jp-national",
                                "reliability": 2.0,
                            }
                        ]
                    }
                )
            )
            with self.assertRaises(RegistryError):
                SourceRegistry.load((bad_path,))


if __name__ == "__main__":
    unittest.main()
