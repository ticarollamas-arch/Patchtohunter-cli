"""NVIDIA Nemotron: testes mockados, sem rede e sem chave real."""
import io, json, os, unittest, urllib.error
from helpers import fresh_home
FAKE="nvapi-fake-test-nao-real"
def make(opener,env=None):
    fresh_home()
    for v in ("NVIDIA_API_KEY","MODEL_API_KEY","META_MODEL_API_KEY","GROQ_API_KEY"): os.environ.pop(v,None)
    os.environ.update(env or {})
    from osph.core.config import Config
    from osph.providers.client import AIClient
    cfg=Config(); return AIClient(cfg,opener=opener),cfg
class FakeResp(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self,*a): self.close()
def ok(cap,text="triagem nemotron"):
    def opener(req,timeout):
        cap.append({"url":req.full_url,"headers":dict(req.header_items()),"body":json.loads(req.data.decode()),"timeout":timeout})
        return FakeResp(json.dumps({"choices":[{"message":{"content":text}}],"usage":{"prompt_tokens":1000000,"completion_tokens":1000000}}).encode())
    return opener
class NemotronTest(unittest.TestCase):
    def test_catalogo_alias_padrao_sem_rede_prioridade(self):
        client,cfg=make(lambda *a:(_ for _ in ()).throw(AssertionError("rede!")),{"NVIDIA_API_KEY":FAKE})
        from osph.providers.client import PROVIDERS,canonical_provider
        self.assertEqual(PROVIDERS["nvidia"]["base"],"https://integrate.api.nvidia.com/v1")
        self.assertEqual(canonical_provider("nemotron"),"nvidia")
        self.assertEqual(cfg.get("providers.priority")[0],"nvidia")
        self.assertEqual(client.pick_model(client.accounts(["nemotron"])[0]),"nvidia/nemotron-3-ultra-550b-a55b")
    def test_payload_headers_teto_custo_zero(self):
        cap=[]; client,cfg=make(ok(cap),{"NVIDIA_API_KEY":FAKE})
        out=client.complete([{"role":"user","content":"oi"}],only=["nemotron"],max_tokens=999999,timeout=44)
        self.assertTrue(out["ok"],out); self.assertEqual(out["provider"],"nvidia"); self.assertEqual(out["cost_usd"],0.0)
        self.assertEqual(cap[0]["url"],"https://integrate.api.nvidia.com/v1/chat/completions")
        self.assertEqual(cap[0]["headers"]["Authorization"],f"Bearer {FAKE}")
        self.assertEqual(cap[0]["body"]["model"],"nvidia/nemotron-3-ultra-550b-a55b")
        self.assertEqual(cap[0]["body"]["max_tokens"],1800); self.assertEqual(cap[0]["timeout"],44)
    def test_trocar_modelo(self):
        cap=[]; client,cfg=make(ok(cap),{"NVIDIA_API_KEY":FAKE})
        cfg.provider_cfg("nvidia")["model"]="nvidia/nemotron-3.5-lightning-30b-a3b"
        out=client.complete([{"role":"user","content":"oi"}],only=["nvidia"])
        self.assertTrue(out["ok"],out); self.assertEqual(cap[0]["body"]["model"],"nvidia/nemotron-3.5-lightning-30b-a3b")
    def test_erro_sanitizado_failover_meta(self):
        def opener(req,timeout):
            if "integrate.api.nvidia.com" in req.full_url:
                raise urllib.error.HTTPError(req.full_url,429,"rate",{},io.BytesIO(f"bad {FAKE}".encode()))
            return FakeResp(json.dumps({"choices":[{"message":{"content":"via muse"}}],"usage":{}}).encode())
        client,cfg=make(opener,{"NVIDIA_API_KEY":FAKE,"MODEL_API_KEY":"mk-fake"})
        out=client.complete([{"role":"user","content":"oi"}])
        self.assertTrue(out["ok"],out); self.assertEqual(out["provider"],"meta"); self.assertNotIn(FAKE,json.dumps(out))
    def test_sem_chave(self):
        client,_=make(lambda *a:None); self.assertNotIn("nvidia",client.configured())
        self.assertFalse(client.complete([{"role":"user","content":"oi"}],only=["nvidia"])["ok"])
if __name__=="__main__": unittest.main()
