"""Connection to the local Ollama service. The only place that talks to a language model."""

from dataclasses import dataclass
from typing import Any, Protocol

import httpx
from langchain_core.messages import HumanMessage, SystemMessage
from langchain_ollama import ChatOllama, OllamaEmbeddings
from ollama import ResponseError
from pydantic import BaseModel

from app.core.config import Settings, get_settings

MAX_OUTPUT_TOKENS = 1_800


class AiError(Exception):
    """A run that ends without a result. The message is shown to users and never contains model output."""


@dataclass(frozen=True)
class Generated:
    """`value` is None when the model did not return the requested structure."""

    value: Any
    input_tokens: int
    output_tokens: int


class LanguageModel(Protocol):
    def generate(self, system: str, prompt: str, schema: type[BaseModel]) -> Generated: ...

    def embed(self, texts: list[str]) -> list[list[float]]: ...


class OllamaModel:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        timeout = {"timeout": settings.ai_request_seconds}
        self._chat = ChatOllama(
            model=settings.ai_model,
            base_url=settings.ollama_url,
            temperature=0,
            num_ctx=settings.ai_context_tokens,
            num_predict=MAX_OUTPUT_TOKENS,
            client_kwargs=timeout,
        )
        self._embeddings = OllamaEmbeddings(
            model=settings.ai_embedding_model, base_url=settings.ollama_url, client_kwargs=timeout
        )

    def generate(self, system: str, prompt: str, schema: type[BaseModel]) -> Generated:
        structured = self._chat.with_structured_output(schema, method="json_schema", include_raw=True)
        answer: Any = self._call(
            self._settings.ai_model, structured.invoke, [SystemMessage(system), HumanMessage(prompt)]
        )
        usage = getattr(answer["raw"], "usage_metadata", None) or {}
        read = usage.get("input_tokens", 0)
        # Ollama cuts off the start of a prompt that is too long, and with it the instructions.
        if read >= self._settings.ai_context_tokens - MAX_OUTPUT_TOKENS:
            raise AiError("The request is too long for the AI model.")
        return Generated(answer["parsed"], read, usage.get("output_tokens", 0))

    def embed(self, texts: list[str]) -> list[list[float]]:
        vectors: list[list[float]] = self._call(
            self._settings.ai_embedding_model, self._embeddings.embed_documents, texts
        )
        return vectors

    @staticmethod
    def _call(model: str, function: Any, argument: Any) -> Any:
        try:
            return function(argument)
        except ResponseError as exc:
            if exc.status_code == 404:
                raise AiError(f"The model {model} is not installed in Ollama.") from exc
            raise AiError("The AI service reported an error. The AI worker log has the details.") from exc
        except httpx.TimeoutException as exc:
            raise AiError("The AI model took too long to answer.") from exc
        except (httpx.HTTPError, ConnectionError) as exc:
            raise AiError("The AI service cannot be reached.") from exc


def get_language_model() -> LanguageModel:
    return OllamaModel(get_settings())
