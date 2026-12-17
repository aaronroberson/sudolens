"""local_only is the default; cloud providers need an explicit opt-in."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sudolens import ai, llm  # noqa: E402
from sudolens.ai_policy import is_local_only, require_allowed  # noqa: E402


def analyzer(**kw):
    return ai.AIAnalyzer(**kw)


class PolicyTests(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ, {}, clear=False)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("SUDOLENS_LOCAL_ONLY", None)
        os.environ.pop("SUDOLENS_LLM_PROVIDER", None)

    def test_default_is_local_only(self):
        self.assertTrue(is_local_only({}))
        self.assertTrue(is_local_only({"local_only": True}))
        self.assertFalse(is_local_only({"local_only": False}))

    def test_env_and_override(self):
        os.environ["SUDOLENS_LOCAL_ONLY"] = "0"
        self.assertFalse(is_local_only({}))
        self.assertTrue(is_local_only({}, override=True))
        os.environ["SUDOLENS_LOCAL_ONLY"] = "1"
        self.assertTrue(is_local_only({"local_only": False}))

    def test_cloud_refused_local_allowed(self):
        with self.assertRaises(RuntimeError) as raised:
            require_allowed("openai", {})
        self.assertIn("local_only", str(raised.exception))
        require_allowed("ollama", {})
        require_allowed("openai", {"local_only": False})


class ResolutionTests(unittest.TestCase):
    def setUp(self):
        for key in ("SUDOLENS_LOCAL_ONLY", "SUDOLENS_LLM_PROVIDER"):
            patcher = mock.patch.dict(os.environ)
            patcher.start()
            self.addCleanup(patcher.stop)
            os.environ.pop(key, None)

    def resolve(self, cfg, ollama=False, keys=("openai",), **kw):
        with mock.patch.object(ai, "load_ai_config", return_value=cfg), \
                mock.patch.object(ai, "_ollama_available", return_value=ollama), \
                mock.patch.object(ai, "_apfel_available", return_value=False), \
                mock.patch.object(ai, "get_resolved_api_key", side_effect=lambda p: "k" if p in keys else ""), \
                mock.patch.object(ai.sys.stdin, "isatty", return_value=False):
            return analyzer(**kw)._resolve_active_provider()[0]

    def test_local_preferred_over_cloud_key(self):
        self.assertEqual(self.resolve({}, ollama=True), "ollama")
        self.assertEqual(self.resolve({"local_only": False}, ollama=True), "ollama")

    def test_cloud_key_alone_is_refused_by_default(self):
        with self.assertRaises(RuntimeError):
            self.resolve({}, ollama=False)

    def test_cloud_key_used_after_opt_in(self):
        self.assertEqual(self.resolve({"local_only": False}, ollama=False), "openai")

    def test_explicit_cloud_provider_refused(self):
        with self.assertRaises(RuntimeError):
            self.resolve({"default_provider": "groq"}, keys=("groq",))
        self.assertEqual(self.resolve({"default_provider": "groq", "local_only": False}, keys=("groq",)), "groq")


class LlmTests(unittest.TestCase):
    def test_openai_unavailable_and_refused_when_local_only(self):
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "k", "SUDOLENS_LOCAL_ONLY": "1"}):
            self.assertFalse(llm.OpenAIProvider.available())
            with self.assertRaises(RuntimeError):
                llm.OpenAIProvider()._client()
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "k", "SUDOLENS_LOCAL_ONLY": "0"}):
            self.assertTrue(llm.OpenAIProvider.available())

    def test_outbound_payload_is_masked(self):
        sent = {}

        class Client:
            class responses:
                @staticmethod
                def create(**kw):
                    sent.update(kw)
                    return mock.Mock(output_text="{}")
        provider = llm.OpenAIProvider(api_key="k")
        with mock.patch.dict(os.environ, {"SUDOLENS_LOCAL_ONLY": "0"}), mock.patch.object(provider, "_client", return_value=Client):
            provider.complete_json("check 10.1.2.3", {"user": "me@example.com"})
        text = str(sent["input"])
        self.assertNotIn("10.1.2.3", text)
        self.assertNotIn("me@example.com", text)


class ConfigureTests(unittest.TestCase):
    def test_noninteractive_cloud_needs_allow_cloud(self):
        with mock.patch.object(ai, "load_ai_config", return_value={}), \
                mock.patch.object(ai, "save_keychain_key") as saved:
            with self.assertRaises(ValueError):
                ai.configure_provider_noninteractive("openai", api_key="k", save_to_keychain=True)
            saved.assert_not_called()

    def test_allow_cloud_turns_local_only_off(self):
        stored = {}
        with mock.patch.object(ai, "load_ai_config", return_value={}), \
                mock.patch.object(ai, "get_resolved_api_key", return_value="k"), \
                mock.patch.object(ai, "save_ai_config", side_effect=lambda c: stored.update(c) or True):
            ai.configure_provider_noninteractive("openai", allow_cloud=True)
        self.assertIs(stored["local_only"], False)


if __name__ == "__main__":
    unittest.main()
