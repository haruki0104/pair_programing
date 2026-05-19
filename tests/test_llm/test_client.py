from pair_agent.config import LLMConfig
from pair_agent.llm.client import LLMClient


def test_client_requires_api_key():
    cfg = LLMConfig()
    cfg.api_key = ""
    import os
    old_key = os.environ.pop("OPENAI_API_KEY", None)
    try:
        try:
            LLMClient(cfg)
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert "API key" in str(e)
    finally:
        if old_key is not None:
            os.environ["OPENAI_API_KEY"] = old_key


def test_client_uses_api_key_from_config():
    cfg = LLMConfig()
    cfg.api_key = "sk-test-key"
    client = LLMClient(cfg)
    assert client.model == "gpt-4o"
    assert client.temperature == 0.2


def test_client_count_tokens():
    cfg = LLMConfig()
    cfg.api_key = "sk-test"
    client = LLMClient(cfg)
    assert client.count_tokens("hello world") == 2
    assert client.count_tokens("a" * 40) == 10
