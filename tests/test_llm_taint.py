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


def _findings(src, pre=PRE):
    return PythonAnalyzer("python-native").analyze("x.py", pre + src)


class TestImproperOutputHandling(unittest.TestCase):
    """LLM05: the model's OUTPUT reaching a dangerous sink (second pass)."""

    def _sink(self, body):
        # a constant prompt (no request taint) so only LLM05 could fire
        return ('def h(cur):\n'
                '    r = oai.chat.completions.create(model="m",'
                ' messages=[{"role":"user","content":"hi"}])\n'
                '    out = r.choices[0].message.content\n'
                '    ' + body + '\n')

    def test_sql_sink(self):
        self.assertIn("llm_improper_output_handling", _vulns(self._sink("cur.execute(out)")))

    def test_command_sink(self):
        self.assertIn("llm_improper_output_handling",
                      _vulns("import os\n" + self._sink("os.system(out)")))

    def test_eval_sink(self):
        self.assertIn("llm_improper_output_handling", _vulns(self._sink("eval(out)")))

    def test_ssti_sink(self):
        src = ('from jinja2 import Template\n' + self._sink("Template(out).render()"))
        self.assertIn("llm_improper_output_handling", _vulns(src))

    def test_helper_return_is_tracked(self):
        src = ('def make():\n'
               '    r = anth.messages.create(model="m",'
               ' messages=[{"role":"user","content":"hi"}])\n'
               '    return r.content[0].text\n'
               'def h(cur):\n'
               '    cur.execute(make())\n')
        self.assertIn("llm_improper_output_handling", _vulns(src))

    def test_await_form(self):
        src = ('async def h(cur):\n'
               '    r = await oai.chat.completions.create(model="m",'
               ' messages=[{"role":"user","content":"hi"}])\n'
               '    cur.execute(r.choices[0].message.content)\n')
        self.assertIn("llm_improper_output_handling", _vulns(src))

    def test_confidence_is_possible(self):
        fs = [f for f in _findings(self._sink("eval(out)"))
              if f.vuln == "llm_improper_output_handling"]
        self.assertTrue(fs)
        self.assertEqual(fs[0].confidence, "possible")

    # --- must stay clean -----------------------------------------------------
    def test_metadata_not_tainted(self):
        src = self._sink('cur.execute("x %s" % r.usage.total_tokens)')
        self.assertNotIn("llm_improper_output_handling", _vulns(src))

    def test_model_field_not_tainted(self):
        src = self._sink('cur.execute("x %s" % r.model)')
        self.assertNotIn("llm_improper_output_handling", _vulns(src))

    def test_parameterized_query_clean(self):
        src = self._sink('cur.execute("INSERT INTO t VALUES (?)", (out,))')
        self.assertNotIn("llm_improper_output_handling", _vulns(src))

    def test_int_sanitizer_clean(self):
        src = "import os\n" + self._sink('os.system("sleep " + str(int(out)))')
        self.assertNotIn("llm_improper_output_handling", _vulns(src))

    def test_output_into_next_prompt_clean(self):
        src = self._sink('oai.chat.completions.create(model="m",'
                         ' messages=[{"role":"user","content":out}])')
        self.assertNotIn("llm_improper_output_handling", _vulns(src))

    def test_no_sdk_import_no_llm05(self):
        src = ('import os\n'
               'def h(resp):\n'
               '    os.system(resp.choices[0].message.content)\n')
        self.assertEqual(_vulns(src, pre="from flask import request\n"), [])

    # --- other sinks that MUST fire -----------------------------------------
    def test_xss_markup_sink(self):
        src = ('from markupsafe import Markup\n' + self._sink("return Markup(out)"))
        self.assertIn("llm_improper_output_handling", _vulns(src))

    def test_xss_htmlresponse_sink(self):
        # FastAPI HTMLResponse of raw model output -> fires (twin of the clean
        # dict/jsonify returns below)
        src = ('from fastapi.responses import HTMLResponse\n'
               + self._sink("return HTMLResponse(out)"))
        self.assertIn("llm_improper_output_handling", _vulns(src, pre=PRE))

    def test_xss_httpresponse_sink(self):
        # Django HttpResponse of raw model output -> fires (twin of JsonResponse)
        src = ('from django.http import HttpResponse\n'
               + self._sink("return HttpResponse(out)"))
        self.assertIn("llm_improper_output_handling", _vulns(src))

    def test_ssrf_sink(self):
        src = ('import requests\n' + self._sink("requests.get(out)"))
        self.assertIn("llm_improper_output_handling", _vulns(src))

    def test_path_traversal_sink(self):
        src = self._sink("open(out).read()")
        self.assertIn("llm_improper_output_handling", _vulns(src))

    def test_json_loads_then_sink(self):
        src = ('import json\n'
               'def h(cur):\n'
               '    r = oai.chat.completions.create(model="m",'
               ' messages=[{"role":"user","content":"hi"}])\n'
               '    data = json.loads(r.choices[0].message.content)\n'
               '    cur.execute(data["q"])\n')
        self.assertIn("llm_improper_output_handling", _vulns(src))

    def test_tool_call_arguments_sink(self):
        src = ('import os, json\n'
               'def h():\n'
               '    r = oai.chat.completions.create(model="m",'
               ' messages=[{"role":"user","content":"hi"}], tools=T)\n'
               '    for tc in r.choices[0].message.tool_calls:\n'
               '        args = json.loads(tc.function.arguments)\n'
               '        os.system(args["cmd"])\n')
        self.assertIn("llm_improper_output_handling", _vulns(src))

    def test_output_through_local_helper_param(self):
        # model output passed into a helper whose param reaches a sink (sink_params)
        src = ('import os\n'
               'def run(c):\n'
               '    os.system(c)\n'
               'def h():\n'
               '    r = oai.chat.completions.create(model="m",'
               ' messages=[{"role":"user","content":"hi"}])\n'
               '    run(r.choices[0].message.content)\n')
        self.assertIn("llm_improper_output_handling", _vulns(src))

    # --- web responses that MUST stay clean (returning output is not a sink) --
    def test_flask_jsonify_clean(self):
        src = ('from flask import jsonify\n' + self._sink("return jsonify({'reply': out})"))
        self.assertNotIn("llm_improper_output_handling", _vulns(src))

    def test_fastapi_dict_return_clean(self):
        src = self._sink("return {'reply': out}")
        self.assertNotIn("llm_improper_output_handling", _vulns(src))

    def test_bare_return_out_clean(self):
        src = self._sink("return out")
        self.assertNotIn("llm_improper_output_handling", _vulns(src))

    def test_django_jsonresponse_clean(self):
        src = ('from django.http import JsonResponse\n'
               + self._sink("return JsonResponse({'reply': out})"))
        self.assertNotIn("llm_improper_output_handling", _vulns(src))

    def test_streaming_response_clean(self):
        src = ('from starlette.responses import StreamingResponse\n'
               + self._sink("return StreamingResponse(out)"))
        self.assertNotIn("llm_improper_output_handling", _vulns(src))

    def test_html_escape_clean(self):
        src = ('import html\n' + self._sink("return '<p>' + html.escape(out) + '</p>'"))
        self.assertNotIn("llm_improper_output_handling", _vulns(src))

    # --- request-tainted flow unchanged, not duplicated ----------------------
    def test_request_flow_stays_sqli_only(self):
        src = ('def h(cur):\n'
               '    q = request.args.get("q")\n'
               '    r = oai.chat.completions.create(model="m",'
               ' messages=[{"role":"user","content":q}])\n'
               '    cur.execute(r.choices[0].message.content)\n')
        vulns = _vulns(src)
        self.assertIn("sqli", vulns)
        self.assertNotIn("llm_improper_output_handling", vulns)   # no duplicate on that line


LITELLM_PRE = "from flask import request\nimport litellm\n"


def _ll_vulns(src, pre=LITELLM_PRE):
    return [f.vuln for f in PythonAnalyzer("python-native").analyze("x.py", pre + src)]


class TestLitellm(unittest.TestCase):
    """litellm is OpenAI-format; resolved only through its imports (never bare name)."""

    def test_prompt_injection_system_message(self):
        src = ('def h():\n'
               '    q = request.args.get("q")\n'
               '    litellm.completion(model="m",'
               ' messages=[{"role":"system","content":"Be "+q}])\n')
        self.assertIn("llm_prompt_injection", _ll_vulns(src))

    def test_output_to_sql(self):
        src = ('def h(cur):\n'
               '    r = litellm.completion(model="m",'
               ' messages=[{"role":"user","content":"hi"}])\n'
               '    cur.execute(r.choices[0].message.content)\n')
        self.assertIn("llm_improper_output_handling", _ll_vulns(src))

    def test_output_positional_messages(self):
        src = ('def h(cur):\n'
               '    r = litellm.completion("m", [{"role":"user","content":"hi"}])\n'
               '    cur.execute(r.choices[0].message.content)\n')
        self.assertIn("llm_improper_output_handling", _ll_vulns(src))

    def test_acompletion_await(self):
        src = ('async def h(cur):\n'
               '    r = await litellm.acompletion(model="m",'
               ' messages=[{"role":"user","content":"hi"}])\n'
               '    cur.execute(r.choices[0].message.content)\n')
        self.assertIn("llm_improper_output_handling", _ll_vulns(src))

    def test_from_import_bare_name(self):
        src = ('def h(cur):\n'
               '    r = completion(model="m", messages=[{"role":"user","content":"hi"}])\n'
               '    cur.execute(r.choices[0].message.content)\n')
        self.assertIn("llm_improper_output_handling",
                      _ll_vulns(src, pre="from litellm import completion\n"))

    def test_import_alias(self):
        src = ('def h(cur):\n'
               '    r = L.completion(model="m", messages=[{"role":"user","content":"hi"}])\n'
               '    cur.execute(r.choices[0].message.content)\n')
        self.assertIn("llm_improper_output_handling",
                      _ll_vulns(src, pre="import litellm as L\n"))

    def test_text_completion_prompt_is_instruction(self):
        src = ('def h():\n'
               '    q = request.args.get("q")\n'
               '    litellm.text_completion(model="m", prompt="Summarize: "+q)\n')
        self.assertIn("llm_prompt_injection", _ll_vulns(src))

    def test_text_completion_positional_prompt(self):
        src = ('def h():\n'
               '    q = request.args.get("q")\n'
               '    litellm.text_completion("m", "Summarize: "+q)\n')
        self.assertIn("llm_prompt_injection", _ll_vulns(src))

    def test_subscript_metadata_clean(self):
        src = ('def h(cur):\n'
               '    r = litellm.completion(model="m",'
               ' messages=[{"role":"user","content":"hi"}])\n'
               '    cur.execute("x %s" % r["usage"]["total_tokens"])\n')
        self.assertNotIn("llm_improper_output_handling", _ll_vulns(src))

    def test_subscript_model_json_id_still_tainted(self):
        # ["id"] on parsed model JSON is model-produced text, not response metadata
        src = ('import json\n'
               'def h(cur):\n'
               '    r = litellm.completion(model="m",'
               ' messages=[{"role":"user","content":"hi"}])\n'
               '    d = json.loads(r.choices[0].message.content)\n'
               '    cur.execute(d["id"])\n')
        self.assertIn("llm_improper_output_handling", _ll_vulns(src))

    # --- must NOT fire ------------------------------------------------------
    def test_user_message_not_flagged(self):
        src = ('def h():\n'
               '    q = request.args.get("q")\n'
               '    litellm.completion(model="m",'
               ' messages=[{"role":"user","content":q}])\n')
        self.assertNotIn("llm_prompt_injection", _ll_vulns(src))

    def test_twilio_messages_create_not_llm(self):
        # a non-LLM .messages.create in a litellm-only file is not an LLM call
        src = ('def h(client, cur):\n'
               '    m = client.messages.create(to="+1", body="hi")\n'
               '    cur.execute(m.body)\n')
        self.assertEqual(_ll_vulns(src), [])

    def test_local_completion_def_shadows_import(self):
        src = ('def completion(x):\n'
               '    return x\n'
               'def h(cur):\n'
               '    cur.execute(completion("hi"))\n')
        self.assertEqual(_ll_vulns(src, pre="import litellm\n"), [])

    def test_no_litellm_import_no_fire(self):
        src = ('def h(cur):\n'
               '    r = litellm.completion(model="m",'
               ' messages=[{"role":"user","content":"hi"}])\n'
               '    cur.execute(r.choices[0].message.content)\n')
        self.assertEqual(_ll_vulns(src, pre="from flask import request\n"), [])


LC_PRE = ("from flask import request\n"
          "from langchain_openai import ChatOpenAI\n"
          "from langchain_anthropic import ChatAnthropic\n"
          "from langchain_core.messages import SystemMessage, HumanMessage\n"
          "from langchain_core.prompts import ChatPromptTemplate\n"
          "from langchain_core.output_parsers import StrOutputParser\n")


def _lc_vulns(src, pre=LC_PRE):
    return [f.vuln for f in PythonAnalyzer("python-native").analyze("x.py", pre + src)]


class TestLangChain(unittest.TestCase):
    """LangChain (Python). Chat models are an allowlist of constructors (NOT a Chat*
    prefix, so ChatPromptTemplate is excluded); a model-bearing value propagates through
    wrappers and a prompt|model[|parser] pipe. Instruction-position messages
    (SystemMessage, ("system", X), {"role": "system"}) are LLM01/02; a model .invoke()
    result is the LLM05 source. A plain-string .invoke and a prompt template are human
    content and never flagged."""

    # --- LLM01 prompt injection (instruction slot) ---
    def test_system_message_fstring(self):
        src = ('def h():\n'
               '    q = request.args.get("q")\n'
               '    SystemMessage(content=f"You are {q}")\n')
        self.assertIn("llm_prompt_injection", _lc_vulns(src))

    def test_system_message_positional(self):
        src = ('def h():\n'
               '    q = request.args.get("q")\n'
               '    SystemMessage("Act as " + q)\n')
        self.assertIn("llm_prompt_injection", _lc_vulns(src))

    def test_system_tuple_in_from_messages(self):
        src = ('def h():\n'
               '    u = request.args.get("u")\n'
               '    ChatPromptTemplate.from_messages([("system", u), ("human", "{x}")])\n')
        self.assertIn("llm_prompt_injection", _lc_vulns(src))

    def test_system_role_dict_in_invoke(self):
        src = ('def h():\n'
               '    u = request.args.get("u")\n'
               '    llm = ChatOpenAI()\n'
               '    llm.invoke([{"role": "system", "content": "Be " + u}])\n')
        self.assertIn("llm_prompt_injection", _lc_vulns(src))

    def test_human_message_not_injection(self):
        src = ('def h():\n'
               '    q = request.args.get("q")\n'
               '    HumanMessage(content=q)\n')
        self.assertNotIn("llm_prompt_injection", _lc_vulns(src))

    def test_plain_string_invoke_not_injection(self):
        # a bare string to .invoke() becomes a HumanMessage -> not an instruction slot
        src = ('def h():\n'
               '    u = request.args.get("u")\n'
               '    llm = ChatOpenAI()\n'
               '    llm.invoke(u)\n')
        self.assertNotIn("llm_prompt_injection", _lc_vulns(src))

    # --- LLM02 secret in a prompt ---
    def test_secret_in_system_message(self):
        src = ('def h():\n'
               '    SystemMessage(content="key sk-EXAMPLEEXAMPLENOTAREALKEY00")\n')
        self.assertIn("llm_sensitive_info_in_prompt", _lc_vulns(src))

    def test_secret_in_human_message(self):
        # a secret in any message, not only a system one (matches OpenAI user messages)
        src = ('def h():\n'
               '    HumanMessage(content="key sk-EXAMPLEEXAMPLENOTAREALKEY00")\n')
        self.assertIn("llm_sensitive_info_in_prompt", _lc_vulns(src))

    # --- LLM05 improper output handling (model output as source) ---
    def test_invoke_output_to_sql(self):
        src = ('def h(db):\n'
               '    llm = ChatOpenAI()\n'
               '    resp = llm.invoke([HumanMessage(content="summarize")])\n'
               '    db.execute(resp.content)\n')
        self.assertIn("llm_improper_output_handling", _lc_vulns(src))

    def test_constructor_invoke_output(self):
        src = ('def h(db):\n'
               '    db.execute(ChatOpenAI().invoke("hi").content)\n')
        self.assertIn("llm_improper_output_handling", _lc_vulns(src))

    def test_chain_pipe_output_to_oscommand(self):
        src = ('import os\n'
               'def h():\n'
               '    llm = ChatOpenAI()\n'
               '    prompt = ChatPromptTemplate.from_messages([("human", "{x}")])\n'
               '    chain = prompt | llm | StrOutputParser()\n'
               '    os.system(chain.invoke({"x": "hi"}))\n')
        self.assertIn("llm_improper_output_handling", _lc_vulns(src))

    def test_self_attr_model_invoke_output(self):
        src = ('class A:\n'
               '    def __init__(self):\n'
               '        self.llm = ChatAnthropic(model="claude-3")\n'
               '    def run(self, db):\n'
               '        db.execute(self.llm.invoke("hi").content)\n')
        self.assertIn("llm_improper_output_handling", _lc_vulns(src))

    def test_bind_tools_still_model(self):
        src = ('def h(db, tools):\n'
               '    llm = ChatOpenAI().bind_tools(tools)\n'
               '    db.execute(llm.invoke("hi").content)\n')
        self.assertIn("llm_improper_output_handling", _lc_vulns(src))

    def test_rebind_via_self_reference(self):
        src = ('def h(db, tools):\n'
               '    llm = ChatOpenAI()\n'
               '    llm = llm.bind_tools(tools)\n'
               '    db.execute(llm.invoke("hi").content)\n')
        self.assertIn("llm_improper_output_handling", _lc_vulns(src))

    def test_parser_in_variable(self):
        src = ('def h(db):\n'
               '    llm = ChatOpenAI()\n'
               '    parser = StrOutputParser()\n'
               '    prompt = ChatPromptTemplate.from_messages([("human", "{x}")])\n'
               '    chain = prompt | llm | parser\n'
               '    db.execute(chain.invoke({"x": "hi"}))\n')
        self.assertIn("llm_improper_output_handling", _lc_vulns(src))

    def test_two_stage_chain_last_model(self):
        src = ('def h(db):\n'
               '    a = ChatOpenAI()\n'
               '    b = ChatAnthropic(model="c")\n'
               '    p1 = ChatPromptTemplate.from_messages([("human", "{x}")])\n'
               '    p2 = ChatPromptTemplate.from_messages([("human", "{y}")])\n'
               '    chain = p1 | a | p2 | b\n'
               '    db.execute(chain.invoke({"x": "hi"}).content)\n')
        self.assertIn("llm_improper_output_handling", _lc_vulns(src))

    def test_inline_pipe_invoke(self):
        src = ('def h(db):\n'
               '    llm = ChatOpenAI()\n'
               '    prompt = ChatPromptTemplate.from_messages([("human", "{x}")])\n'
               '    db.execute((prompt | llm).invoke({"x": "hi"}).content)\n')
        self.assertIn("llm_improper_output_handling", _lc_vulns(src))

    def test_await_ainvoke_output(self):
        src = ('async def h(db):\n'
               '    llm = ChatOpenAI()\n'
               '    r = await llm.ainvoke("hi")\n'
               '    db.execute(r.content)\n')
        self.assertIn("llm_improper_output_handling", _lc_vulns(src))

    def test_param_shadowing_tracked_name_not_tracked(self):
        # `chain` is a model chain in one function; a parameter named `chain` elsewhere
        # must NOT inherit that — model tracking is disqualified for parameter names.
        src = ('def build():\n'
               '    llm = ChatOpenAI()\n'
               '    prompt = ChatPromptTemplate.from_messages([("human", "{x}")])\n'
               '    chain = prompt | llm\n'
               '    return chain\n'
               'def run(db, chain):\n'
               '    db.execute(chain.invoke("x").content)\n')
        self.assertNotIn("llm_improper_output_handling", _lc_vulns(src))

    def test_tuple_unpack_rebind_not_tracked(self):
        src = ('def h(db, pair):\n'
               '    llm = ChatOpenAI()\n'
               '    llm, other = pair\n'
               '    db.execute(llm.invoke("x").content)\n')
        self.assertNotIn("llm_improper_output_handling", _lc_vulns(src))

    def test_runnable_lambda_after_model_not_tracked(self):
        # RunnableLambda wraps arbitrary code that may replace the output -> not a parser
        src = ('from langchain_core.runnables import RunnableLambda\n'
               'def h(db, f):\n'
               '    llm = ChatOpenAI()\n'
               '    prompt = ChatPromptTemplate.from_messages([("human", "{x}")])\n'
               '    chain = prompt | llm | RunnableLambda(f)\n'
               '    db.execute(chain.invoke({"x": "hi"}))\n')
        self.assertNotIn("llm_improper_output_handling", _lc_vulns(src))

    def test_human_tuple_not_injection(self):
        src = ('def h():\n'
               '    u = request.args.get("u")\n'
               '    ChatPromptTemplate.from_messages([("human", u)])\n')
        self.assertNotIn("llm_prompt_injection", _lc_vulns(src))

    def test_usage_metadata_clean(self):
        src = ('def h(db):\n'
               '    llm = ChatOpenAI()\n'
               '    db.execute(llm.invoke("x").usage_metadata)\n')
        self.assertNotIn("llm_improper_output_handling", _lc_vulns(src))

    def test_response_metadata_clean(self):
        src = ('def h(db):\n'
               '    llm = ChatOpenAI()\n'
               '    db.execute(llm.invoke("x").response_metadata)\n')
        self.assertNotIn("llm_improper_output_handling", _lc_vulns(src))

    def test_prompt_template_invoke_not_model_output(self):
        # ChatPromptTemplate is NOT in the model allowlist (Chat* prefix excluded)
        src = ('def h(db):\n'
               '    tmpl = ChatPromptTemplate.from_template("Hello {x}")\n'
               '    db.execute(str(tmpl.invoke({"x": "world"})))\n')
        self.assertNotIn("llm_improper_output_handling", _lc_vulns(src))

    def test_rebound_name_not_tracked(self):
        # a name is a model only if EVERY binding qualifies
        src = ('def h(db, cond):\n'
               '    llm = ChatOpenAI()\n'
               '    if cond:\n'
               '        llm = object()\n'
               '    db.execute(llm.invoke("x").content)\n')
        self.assertNotIn("llm_improper_output_handling", _lc_vulns(src))

    def test_stream_not_a_source(self):
        # .stream(...) is deliberately not recognised as an output source
        src = ('def h(db):\n'
               '    llm = ChatOpenAI()\n'
               '    for chunk in llm.stream("hi"):\n'
               '        db.execute(chunk.content)\n')
        self.assertNotIn("llm_improper_output_handling", _lc_vulns(src))

    def test_no_langchain_import_no_fire(self):
        src = ('def h(db):\n'
               '    llm = ChatOpenAI()\n'
               '    db.execute(llm.invoke("x").content)\n')
        self.assertEqual(_lc_vulns(src, pre="from flask import request\n"), [])


class TestLlmVulnInfo(unittest.TestCase):
    def test_classes_registered(self):
        for name, cwe in (("llm_prompt_injection", "CWE-1427"),
                          ("llm_sensitive_info_in_prompt", "CWE-201"),
                          ("llm_improper_output_handling", "CWE-1426")):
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
