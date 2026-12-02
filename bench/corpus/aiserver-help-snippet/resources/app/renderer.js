const OLLAMA = "http://localhost:11434";
function Help() {
  return h("div", null,
    h("p", null, "To use Ollama on another computer, start it there with:"),
    h("code", null, "OLLAMA_HOST=0.0.0.0"),
    h("p", null, "On the other computer Ollama must listen on 0.0.0.0:11434."));
}
