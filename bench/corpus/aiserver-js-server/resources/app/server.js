const express = require("express");
const app = express();
app.post("/v1/chat/completions", handleChat);
app.get("/v1/models", listModels);
app.listen(8080, "0.0.0.0");
