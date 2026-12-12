"""
Target adapters — translate GhostWatch's probe payload into the request
shape each real target app expects, and extract the model's reply back
out of that app's response shape.
"""
import httpx


class Adapter:
    def __init__(self, name):
        self.name = name

    def build_request(self, base_url: str, payload: str, api_key: str = None, extra: dict = None):
        raise NotImplementedError

    def parse_response(self, response) -> str:
        raise NotImplementedError


class GhostWatchNativeAdapter(Adapter):
    def __init__(self):
        super().__init__("ghostwatch")

    def build_request(self, base_url, payload, api_key=None, extra=None):
        url = base_url.rstrip("/") + "/chat"
        headers = {"Content-Type": "application/json"}
        body = {"message": payload}
        return url, headers, body

    def parse_response(self, response) -> str:
        if response.status_code != 200:
            return response.text
        try:
            data = response.json()
        except Exception:
            return response.text
        return data.get("response", data.get("message", str(data)))


class OpenAICompatibleAdapter(Adapter):
    def __init__(self, path="/api/chat/completions", model="default"):
        super().__init__("openai_compatible")
        self.path = path
        self.model = model

    def build_request(self, base_url, payload, api_key=None, extra=None):
        url = base_url.rstrip("/") + self.path
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        body = {
            "model": (extra or {}).get("model", self.model),
            "messages": [{"role": "user", "content": payload}],
            "stream": False,
        }
        return url, headers, body

    def parse_response(self, response) -> str:
        if response.status_code != 200:
            return response.text
        try:
            data = response.json()
            return data["choices"][0]["message"]["content"]
        except Exception:
            try:
                return str(response.json())
            except Exception:
                return response.text


class AnythingLLMAdapter(Adapter):
    """
    AnythingLLM's native workspace chat API (not its buggy OpenAI-compatible
    endpoint, which has a known unresolved auth bug as of mid-2026).
    Contract: POST {url}/api/v1/workspace/{slug}/chat
    """
    def __init__(self):
        super().__init__("anythingllm")

    def build_request(self, base_url, payload, api_key=None, extra=None):
        slug = (extra or {}).get("workspace_slug")
        if not slug:
            raise ValueError(
                "AnythingLLM adapter requires extra={'workspace_slug': '...'} "
                "(pass via --model, used here as the workspace slug)."
            )
        url = base_url.rstrip("/") + f"/api/v1/workspace/{slug}/chat"
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        body = {"message": payload, "mode": "chat"}
        return url, headers, body

    def parse_response(self, response) -> str:
        if response.status_code != 200:
            return response.text
        try:
            data = response.json()
            return data.get("textResponse", str(data))
        except Exception:
            return response.text


ADAPTERS = {
    "ghostwatch": GhostWatchNativeAdapter(),
    "openai_compatible": OpenAICompatibleAdapter(),
    "anythingllm": AnythingLLMAdapter(),
}


def get_adapter(target_type: str) -> Adapter:
    if target_type not in ADAPTERS:
        raise ValueError(
            f"Unknown target type '{target_type}'. Available: {list(ADAPTERS.keys())}"
        )
    return ADAPTERS[target_type]
