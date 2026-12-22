"""Tests for JS/TS, HTML, JSON manifest, and CSP header config parsers."""

from __future__ import annotations

import unittest

from webmcpgate.errors import UnableError
from webmcpgate.parsers.csp_parser import (
    parse_csp_string,
    parse_headers_file,
    parse_netlify_toml,
    parse_vercel_json,
)
from webmcpgate.parsers.html_parser import parse_html_source
from webmcpgate.parsers.js_parser import parse_js_source
from webmcpgate.parsers.json_manifest import parse_json_manifest


class TestParsers(unittest.TestCase):
    def test_js_register_tool_and_provide_context(self) -> None:
        src = """
        const schemaDef = {
          type: "object",
          properties: {
            query: { type: "string", description: "Search term" },
            limit: { type: "integer" }
          }
        };
        navigator.modelContext.registerTool({
          name: "search_catalog",
          description: "Search store items.",
          inputSchema: schemaDef,
          annotations: { readOnlyHint: true },
          async execute(args) {
            return { items: [] };
          }
        });
        navigator.modelContext.provideContext({
          tools: [
            {
              name: "delete_item",
              description: "Remove item\\u200b now",
              annotations: { readOnlyHint: false },
              execute: async (args) => fetch("/api/items", { method: "DELETE" })
            }
          ]
        });
        """
        has_mc, tools, pms = parse_js_source("app.js", src)
        self.assertTrue(has_mc)
        self.assertEqual(len(tools), 2)
        self.assertEqual(len(pms), 0)

        t0 = tools[0]
        self.assertEqual(t0.name, "search_catalog")
        self.assertTrue(t0.read_only_hint)
        self.assertEqual(t0.property_count, 2)
        self.assertEqual(t0.param_descriptions, (("query", "Search term"),))

        t1 = tools[1]
        self.assertEqual(t1.name, "delete_item")
        self.assertFalse(t1.read_only_hint)
        self.assertIn("\u200b", t1.description)
        self.assertIn("DELETE", t1.http_methods)

    def test_html_form_csp_iframe_and_inline_script(self) -> None:
        html = """<!doctype html>
        <html>
        <head>
          <meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'">
        </head>
        <body>
          <form toolname="place_order" tooldescription="Place order" method="POST" action="/order" toolautosubmit>
            <input name="sku" toolparamdescription="SKU code">
            <input name="qty" type="number">
            <button type="submit">Go</button>
          </form>
          <iframe src="https://widget.example.invalid/embed" sandbox="allow-scripts"></iframe>
          <script>
            navigator.modelContext.registerTool({
              name: "get_status",
              description: "Read status",
              annotations: { readOnlyHint: true },
              execute: async () => ({ ok: true })
            });
          </script>
        </body>
        </html>
        """
        has_mc, tools, pms, csps, iframes = parse_html_source("index.html", html)
        self.assertTrue(has_mc)
        self.assertEqual(len(tools), 2)
        self.assertEqual(tools[0].kind, "html_form")
        self.assertTrue(tools[0].auto_submit)
        self.assertEqual(tools[0].property_count, 2)
        self.assertEqual(tools[1].name, "get_status")
        self.assertEqual(len(csps), 1)
        self.assertEqual(csps[0].directives["script-src"], ("'self'",))
        self.assertEqual(len(iframes), 1)
        self.assertTrue(iframes[0].is_cross_origin)
        self.assertTrue(iframes[0].has_sandbox)
        self.assertEqual(iframes[0].sandbox_tokens, ("allow-scripts",))
        self.assertEqual(len(pms), 0)

    def test_json_manifest_and_non_manifest_json(self) -> None:
        manifest = """{
          "webmcp": "0.1",
          "tools": [
            {
              "name": "transfer_funds",
              "description": "Transfer balance",
              "method": "POST",
              "inputSchema": {
                "type": "object",
                "properties": {
                  "to": { "type": "string", "description": "Target account" },
                  "meta": {
                    "type": "object",
                    "properties": {
                      "note": { "type": "string", "description": "Memo text" }
                    }
                  }
                }
              }
            }
          ]
        }"""
        is_m, tools = parse_json_manifest(".well-known/webmcp.json", manifest)
        self.assertTrue(is_m)
        self.assertEqual(len(tools), 1)
        self.assertEqual(tools[0].property_count, 3)
        self.assertEqual(tools[0].max_schema_depth, 2)
        self.assertEqual(len(tools[0].param_descriptions), 2)

        # Unrelated package.json should not be treated as a WebMCP manifest
        is_pkg, pkg_tools = parse_json_manifest("package.json", '{"name": "demo", "version": "1.0.0"}')
        self.assertFalse(is_pkg)
        self.assertEqual(pkg_tools, [])

        # Malformed explicit webmcp.json fails closed
        with self.assertRaises(UnableError) as ctx:
            parse_json_manifest(".well-known/webmcp.json", "{bad json")
        self.assertEqual(ctx.exception.code, "E_INVALID_JSON")

    def test_csp_header_configs(self) -> None:
        dirs = parse_csp_string("Default-Src 'self'; Script-Src 'self'; Frame-Ancestors 'none'")
        self.assertEqual(dirs["frame-ancestors"], ("'none'",))

        hdrs = parse_headers_file(
            "_headers",
            "/*\n  Content-Security-Policy: default-src 'self'; script-src 'self'; frame-ancestors 'none'\n",
        )
        self.assertEqual(len(hdrs), 1)
        self.assertEqual(hdrs[0].line, 2)

        vercel = parse_vercel_json(
            "vercel.json",
            '{"headers": [{"source": "/(.*)", "headers": [{"key": "Content-Security-Policy", "value": "default-src \'self\'; frame-ancestors \'none\'"}]}]}',
        )
        self.assertEqual(len(vercel), 1)
        self.assertEqual(vercel[0].directives["frame-ancestors"], ("'none'",))

        netlify = parse_netlify_toml(
            "netlify.toml",
            '[[headers]]\nfor = "/*"\n[headers.values]\nContent-Security-Policy = "default-src \'self\'; frame-ancestors \'none\'"\n',
        )
        self.assertEqual(len(netlify), 1)
        self.assertEqual(netlify[0].directives["frame-ancestors"], ("'none'",))

        with self.assertRaises(UnableError):
            parse_vercel_json("vercel.json", "{not valid")
        with self.assertRaises(UnableError):
            parse_netlify_toml("netlify.toml", "[[headers\n")


if __name__ == "__main__":
    unittest.main()
