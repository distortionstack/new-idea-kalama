# Revised prompt responses — received for review

Three responses were supplied in chat with researcher-reported model labels. The response text was separated from the labels and saved in `../received/`, with a final newline. Original provider export bytes, exact model IDs, channel, settings, and evidence of the actual transmitted prompt are unavailable. Each packet contains the saved response and the prepared prompt; this association is based on the researcher submission. The earlier `NOT_RUN` packets remain intact.

| Model | Response SHA-256 | Parser | Validator |
|---|---|---|---|
| Gemini Hydrogen | `49ab5d5f9c0389c9eda841ce0e524b780d3b8a940b9c79b43f6a8a13d5ec832c` | parsed | valid, policy CONSISTENT |
| Qwen 3.7 Plus | `77e657479b7b711661b2d2a2c199e724c604aaf194054fc9cd7a6dadfe654f22` | error | NOT_RUN |
| GPT-5.6 | `22a1f116e99517fa8bc361c633b1211c5e48bad03e6b7d5726593563bd45c5bb` | error | NOT_RUN |

Both parser errors are `expected a JSON metadata block and optional separate script block`. As submitted, Qwen includes an additional outer `markdown` fence; GPT includes unfenced JSON and no script. This assessment applies to the text received in chat; formatting in the original provider interface is unverified. No response was normalized or amended.

Each packet contains its automatic assessment, checklist, record, evidence, prompt and hashes. Prompt size is recorded; input/output tokens, processing time, monetary cost, human effort and retry count remain unavailable without measurement. Human reviews remain pending. An automatic valid result does not establish successful remediation; no script was executed.
