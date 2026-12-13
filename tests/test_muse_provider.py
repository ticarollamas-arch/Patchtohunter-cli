"""Provedor Meta Muse (meta/muse): testes mockados, sem rede e sem chave real."""
import io
import json
import os
import unittest
import urllib.error
from unittest import mock

from helpers import fresh_home

FAKE_KEY = "mk-fake-test-key-nao-real"


def make_client(opener, env=None):
    fresh_home()
    for var in ("MODEL_API_KEY", "META_MODEL_API_KEY", "GROQ_API_KEY"):
        os.environ.pop(var, None)
    os.environ.update(env or {})
    from osph.core.config import Config
    from osph.providers.client import AIClient
    cfg = Config()
    return AIClient(cfg, opener=opener), cfg


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def ok_opener(captured, text="resposta muse", usage=None):
    def opener(req, timeout):
        captured.append({"url": req.full_url, "headers": dict(req.header_items()),
                         "body": json.loads(req.data.decode()), "timeout": timeout})
        data = json.dumps({"choices": [{"message": {"content": text}}],
                           "usage": usage or {"prompt_tokens": 1_000_000,
                                              "completion_tokens": 1_000_000}}).encode()
        return FakeResp(data)
    return opener


class MuseProviderTest(unittest.TestCase):
    def test_catalogo_alias_e_modelo_padrao_sem_rede(self):
        client, cfg = make_client(opener=lambda *a: (_ for _ in ()).throw(AssertionError("rede!")),
                                  env={"MODEL_API_KEY": FAKE_KEY})
        from osph.providers.client import PROVIDERS, canonical_provider
        self.assertEqual(PROVIDERS["meta"]["base"], "https://api.meta.ai/v1")
        self.assertEqual(canonical_provider("muse"), "meta")
        self.assertIn("meta", client.configured())
        acc = client.accounts(["muse"])[0]
        self.assertEqual(client.pick_model(acc), "muse-spark-1.3")

    def test_payload_headers_parse_custo_e_teto_tokens(self):
        captured = []
        client, cfg = make_client(ok_opener(captured), env={"META_MODEL_API_KEY": FAKE_KEY})
        cfg.provider_cfg("meta")["model"] = "muse-wonder-1.0"
        out = client.complete([{"role": "user", "content": "oi"}], max_tokens=999999, timeout=33)
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["text"], "resposta muse")
        self.assertEqual(captured[0]["url"], "https://api.meta.ai/v1/chat/completions")
        self.assertEqual(captured[0]["headers"]["Authorization"], f"Bearer {FAKE_KEY}")
        self.assertEqual(captured[0]["body"]["model"], "muse-wonder-1.0")
        self.assertEqual(captured[0]["body"]["max_tokens"], 1800)  # teto configurável
        self.assertEqual(captured[0]["timeout"], 33)
        self.assertAlmostEqual(out["cost_usd"], 24.0)  # 1M in US$4 + 1M out US$20

    def test_sem_chave_nao_configura(self):
        client, _ = make_client(opener=lambda *a: None)
        self.assertNotIn("meta", client.configured())
        out = client.complete([{"role": "user", "content": "oi"}], only=["meta"])
        self.assertFalse(out["ok"])

    def test_erro_http_sanitizado_e_failover(self):
        calls = []

        def opener(req, timeout):
            calls.append(req.full_url)
            if "api.meta.ai" in req.full_url:
                raise urllib.error.HTTPError(req.full_url, 401, "unauthorized", {},
                                             io.BytesIO(f"bad key {FAKE_KEY}".encode()))
            data = json.dumps({"choices": [{"message": {"content": "via groq"}}],
                               "usage": {}}).encode()
            return FakeResp(data)

        client, cfg = make_client(opener, env={"MODEL_API_KEY": FAKE_KEY, "GROQ_API_KEY": "g-fake"})
        cfg.provider_cfg("groq")["model"] = "llama-test"
        out = client.complete([{"role": "user", "content": "oi"}])
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["provider"], "groq")          # failover preservado
        self.assertNotIn(FAKE_KEY, json.dumps(out))         # chave nunca vaza em erro/log

    def test_orcamento_mensal_bloqueia(self):
        captured = []
        client, cfg = make_client(ok_opener(captured), env={"MODEL_API_KEY": FAKE_KEY})
        cfg.set("providers.monthly_budget_usd", 0.01)

        class DB:
            def query(self, *a):
                return [{"s": 5.0}]

            def execute(self, *a):
                pass

        client.db = DB()
        out = client.complete([{"role": "user", "content": "oi"}])
        self.assertFalse(out["ok"])
        self.assertIn("orçamento", out["error"])
        self.assertEqual(captured, [])


if __name__ == "__main__":
    unittest.main()
