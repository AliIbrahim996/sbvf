"""Tests for OWASP-LLM taint rules in the Python analyzer
(sbvf/sast/python_analyzer.py): LLM01 prompt injection and LLM02 hard-coded
secret in a prompt.

Driven through ``PythonAnalyzer`` directly so the assertions isolate the taint
logic from the regex rule engine. Offline; no network.

Runnable with pytest or `python -m tests.test_llm_taint`.
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sbvf.sast.python_analyzer import PythonAnalyzer           # noqa: E402
from sbvf.sast.sarif import to_sarif                            # noqa: E402
from sbvf.sast.model import VULN_INFO, OWASP_2021, OWASP_2025   # noqa: E402

PRE = "from flask import request\nfrom openai import OpenAI\nfrom anthropic import Anthropic\noai = OpenAI()\nanth = Anthropic()\n"


def _vulns(src, pre=PRE):
    findings = PythonAnalyzer("python-native").analyze("x.py", pre + src)
    return [f.vuln for f in findings]


class TestPromptInjection(unittest.TestCase):
    def test_anthropic_system(self):
        src = ('def h():\n'
               '    q = request.args.get("q")\n'
               '    anth.messages.create(model="m", system="You are "+q,'
               ' messages=[{"role":"user","content":"hi"}])\n')
        self.assertIn("llm_prompt_injection", _vulns(src))

    def test_openai_responses_instructions(self):
        src = ('def h():\n'
               '    q = request.args.get("q")\n'
               '    oai.responses.create(model="m", instructions=f"Act as {q}", input="hi")\n')
        self.assertIn("llm_prompt_injection", _vulns(src))

    def test_system_role_message(self):
        src = ('def h():\n'
               '    q = request.args.get("q")\n'
               '    oai.chat.completions.create(model="m",'
               ' messages=[{"role":"system","content":"Sys "+q},{"role":"user","content":"hi"}])\n')
        self.assertIn("llm_prompt_injection", _vulns(src))

    def test_roleless_prompt(self):
        src = ('def h():\n'
               '    q = request.args.get("q")\n'
               '    oai.completions.create(model="m", prompt=f"Summarize: {q}")\n')
        self.assertIn("llm_prompt_injection", _vulns(src))

    def test_user_role_is_not_flagged(self):
        # putting user input in a user-role message is the correct pattern
        src = ('def h():\n'
               '    q = request.args.get("q")\n'
               '    oai.chat.completions.create(model="m",'
               ' messages=[{"role":"system","content":"You are a bot"},{"role":"user","content":q}])\n')
        self.assertNotIn("llm_prompt_injection", _vulns(src))

    def test_constant_instruction_is_not_flagged(self):
        src = ('def h():\n'
               '    oai.chat.completions.create(model="m",'
               ' messages=[{"role":"system","content":"You are a bot"}])\n')
        self.assertNotIn("llm_prompt_injection", _vulns(src))

    def test_dynamic_messages_var_not_flagged(self):
        # role cannot be determined statically -> do not flag
        src = ('def h():\n'
               '    q = request.args.get("q")\n'
               '    msgs = []\n'
               '    msgs.append({"role":"system","content":"You are "+q})\n'
               '    oai.chat.completions.create(model="m", messages=msgs)\n')
        self.assertNotIn("llm_prompt_injection", _vulns(src))

    def test_no_sdk_import_means_no_llm_analysis(self):
        src = ('def h():\n'
               '    q = request.args.get("q")\n'
               '    something.create(model="m", system="You are "+q)\n')
        # no openai/anthropic import in this file
        self.assertEqual(_vulns(src, pre="from flask import request\n"), [])

    def test_messages_list_bound_to_variable(self):
        # messages=var where var is a list literal (the common OpenAI-docs shape)
        src = ('def h():\n'
               '    q = request.args.get("q")\n'
               '    m = [{"role":"system","content":"You are "+q}]\n'
               '    oai.chat.completions.create(model="m", messages=m)\n')
        self.assertIn("llm_prompt_injection", _vulns(src))

    def test_old_sdk_chatcompletion(self):
        src = ('def h():\n'
               '    q = request.args.get("q")\n'
               '    oai.ChatCompletion.create(model="m",'
               ' messages=[{"role":"system","content":"You are "+q}])\n')
        self.assertIn("llm_prompt_injection", _vulns(src))


class TestSensitiveInfoInPrompt(unittest.TestCase):
    def test_hardcoded_secret_literal_in_content(self):
        src = ('def h():\n'
               '    oai.chat.completions.create(model="m",'
               ' messages=[{"role":"user","content":"key sk-EXAMPLEEXAMPLENOTAREALKEY00"}])\n')
        self.assertIn("llm_sensitive_info_in_prompt", _vulns(src))

    def test_secret_var_into_system(self):
        src = ('def h():\n'
               '    tok = "ghp_EXAMPLEEXAMPLENOTAREALTOKEN00000"\n'
               '    anth.messages.create(model="m", system="token "+tok,'
               ' messages=[{"role":"user","content":"hi"}])\n')
        self.assertIn("llm_sensitive_info_in_prompt", _vulns(src))

    def test_module_level_secret_in_prompt(self):
        # a module-level secret literal used inside a handler's prompt
        src = ('TOKEN = "ghp_EXAMPLEEXAMPLENOTAREALTOKEN00000"\n'
               'def h():\n'
               '    oai.chat.completions.create(model="m",'
               ' messages=[{"role":"user","content":"use "+TOKEN}])\n')
        self.assertIn("llm_sensitive_info_in_prompt", _vulns(src))

    def test_api_key_constructor_not_flagged_by_llm_class(self):
        # the client-constructor api_key is NOT an llm_sensitive_info_in_prompt
        # (the pre-existing hardcoded_secret rule covers a literal key in source)
        src = ('def h():\n'
               '    client = OpenAI(api_key="sk-EXAMPLEEXAMPLENOTAREALKEY00")\n'
               '    client.chat.completions.create(model="m",'
               ' messages=[{"role":"user","content":"hi"}])\n')
        self.assertNotIn("llm_sensitive_info_in_prompt", _vulns(src))

    def test_env_secret_not_flagged(self):
        src = ('import os\n'
               'def h():\n'
               '    k = os.getenv("API_KEY")\n'
               '    oai.responses.create(model="m", instructions="use "+k, input="hi")\n')
        self.assertNotIn("llm_sensitive_info_in_prompt", _vulns(src))

    def test_plain_prompt_not_flagged(self):
        src = ('def h():\n'
               '    oai.chat.completions.create(model="m",'
               ' messages=[{"role":"user","content":"just a normal question"}])\n')
        self.assertNotIn("llm_sensitive_info_in_prompt", _vulns(src))

    def test_hyphenated_words_not_flagged(self):
        # "task-management-system" contains the substring "sk-management-system";
        # the left boundary + digit requirement must stop that natural-language FP
        for phrase in ("a task-management-system assistant",
                       "risk-adjusted-returns advisor",
                       "kiosk-mode-configuration helper"):
            src = ('def h():\n'
                   '    oai.chat.completions.create(model="m",'
                   ' messages=[{"role":"user","content":"' + phrase + '"}])\n')
            self.assertNotIn("llm_sensitive_info_in_prompt", _vulns(src), phrase)


class TestLlmVulnInfo(unittest.TestCase):
    def test_classes_registered(self):
        for name, cwe in (("llm_prompt_injection", "CWE-1427"),
                          ("llm_sensitive_info_in_prompt", "CWE-201")):
            info = VULN_INFO[name]
            self.assertEqual(info["cwe"], cwe)
            self.assertEqual(info["severity"], "high")
            self.assertIn(info["owasp_2021"], OWASP_2021)
            self.assertIn(info["owasp_2025"], OWASP_2025)
            self.assertTrue(info["owasp_llm"].endswith(":2025"))

    def test_sarif_surfaces_owasp_llm(self):
        result = {"root": "x", "frameworks": {}, "files_scanned": 1,
                  "findings": [{"vuln": "llm_prompt_injection", "file": "a.py",
                                "line": 3, "sink": "oai.chat.completions.create",
                                "source": "request.args", "confidence": "likely"}],
                  "counts": {}}
        sarif = json.dumps(to_sarif(result))
        self.assertIn("external/owasp-llm/llm01", sarif)
        self.assertIn("1427", sarif)


class TestLlmTaintJs(unittest.TestCase):
    """The JS/TS counterpart of the LLM rules, driven through JsAnalyzer. Mirrors
    the Python cases and adds the Vercel-AI `prompt` (user-role) distinction."""

    @staticmethod
    def _vulns(src, fw="express"):
        from sbvf.sast.js import JsAnalyzer
        return sorted(f.vuln for f in JsAnalyzer(fw).analyze("app.js", src))

    def test_openai_system_role_message(self):
        src = ("const OpenAI = require('openai');\n"
               "app.post('/x', (req, res) => {\n"
               "  openai.chat.completions.create({ messages: ["
               "{role:'system', content: req.body.sys}, {role:'user', content:'hi'}] });\n"
               "});\n")
        self.assertIn("llm_prompt_injection", self._vulns(src))

    def test_user_role_message_not_flagged(self):
        src = ("const OpenAI = require('openai');\n"
               "app.post('/x', (req, res) => {\n"
               "  openai.chat.completions.create({ messages: [{role:'user', content: req.body.q}] });\n"
               "});\n")
        self.assertNotIn("llm_prompt_injection", self._vulns(src))

    def test_vercel_prompt_is_user_position_not_flagged(self):
        # Vercel AI `prompt` maps to a USER message (confirmed vs the SDK docs),
        # so request taint there is not an instruction-position injection.
        src = ("import { generateText } from 'ai';\n"
               "app.post('/x', (req, res) => { generateText({ prompt: req.body.q }); });\n")
        self.assertNotIn("llm_prompt_injection", self._vulns(src))

    def test_vercel_system_flagged(self):
        src = ("import { generateText } from 'ai';\n"
               "app.post('/x', (req, res) => { generateText({ system: req.query.s, prompt: 'hi' }); });\n")
        self.assertIn("llm_prompt_injection", self._vulns(src))

    def test_anthropic_system_flagged(self):
        src = ("const Anthropic = require('@anthropic-ai/sdk');\n"
               "app.post('/x', (req,res)=>{ anthropic.messages.create({ system: req.body.s, messages: [] }); });\n")
        self.assertIn("llm_prompt_injection", self._vulns(src))

    def test_legacy_completions_prompt_flagged(self):
        src = ("const OpenAI = require('openai');\n"
               "app.post('/x',(req,res)=>{ openai.completions.create({ prompt: req.body.p }); });\n")
        self.assertIn("llm_prompt_injection", self._vulns(src))

    def test_messages_variable_not_flagged(self):
        src = ("const OpenAI = require('openai');\n"
               "app.post('/x',(req,res)=>{ const msgs=[{role:'system',content:req.body.s}];\n"
               "  openai.chat.completions.create({ messages: msgs }); });\n")
        self.assertNotIn("llm_prompt_injection", self._vulns(src))

    def test_no_sdk_import_no_analysis(self):
        # A Twilio `messages.create({ body })` in a file with no LLM import.
        src = ("app.post('/x',(req,res)=>{ client.messages.create({ body: req.body.msg }); });\n")
        self.assertEqual(self._vulns(src), [])

    def test_secret_literal_in_instructions(self):
        src = ("const OpenAI = require('openai');\n"
               "openai.responses.create({ instructions: 'key is sk-abcdef0123456789abcd', input: 'x' });\n")
        self.assertIn("llm_sensitive_info_in_prompt", self._vulns(src))

    def test_constructor_api_key_not_llm_secret(self):
        src = ("const OpenAI = require('openai');\n"
               "const o = new OpenAI({ apiKey: 'sk-abcdef0123456789abcd' });\n")
        self.assertNotIn("llm_sensitive_info_in_prompt", self._vulns(src))

    def test_llm_call_and_xss_both_reported(self):
        src = ("const OpenAI = require('openai');\n"
               "app.get('/x',(req,res)=>{\n"
               "  openai.chat.completions.create({ messages:[{role:'system',content:req.query.s}] });\n"
               "  res.send('<h1>'+req.query.name+'</h1>');\n"
               "});\n")
        self.assertEqual(self._vulns(src), ["llm_prompt_injection", "xss"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
