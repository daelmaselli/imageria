"""Exercise browser request mapping with JavaScriptCore when installed."""
import ctypes
import ctypes.util
import json
from pathlib import Path
import unittest


class DashboardActionsTest(unittest.TestCase):
    def test_forms_use_api_and_require_explicit_publication_confirmation(self):
        library = ctypes.util.find_library('javascriptcoregtk-4.1') or ctypes.util.find_library('javascriptcoregtk-6.0')
        if not library:
            self.skipTest('JavaScriptCore is unavailable')
        js = ctypes.CDLL(library)
        ptr = ctypes.c_void_p
        js.JSGlobalContextCreate.argtypes, js.JSGlobalContextCreate.restype = [ptr], ptr
        js.JSGlobalContextRelease.argtypes = [ptr]
        js.JSStringCreateWithUTF8CString.argtypes, js.JSStringCreateWithUTF8CString.restype = [ctypes.c_char_p], ptr
        js.JSStringRelease.argtypes = [ptr]
        js.JSEvaluateScript.argtypes, js.JSEvaluateScript.restype = [ptr, ptr, ptr, ptr, ctypes.c_int, ctypes.POINTER(ptr)], ptr
        js.JSValueToStringCopy.argtypes, js.JSValueToStringCopy.restype = [ptr, ptr, ctypes.POINTER(ptr)], ptr
        js.JSStringGetMaximumUTF8CStringSize.argtypes, js.JSStringGetMaximumUTF8CStringSize.restype = [ptr], ctypes.c_size_t
        js.JSStringGetUTF8CString.argtypes, js.JSStringGetUTF8CString.restype = [ptr, ctypes.c_char_p, ctypes.c_size_t], ctypes.c_size_t
        stubs = '''var requests=[];var listener; class Element {constructor(tag){this.tag=tag;this.children=[];this.style={};} append(...nodes){this.children.push(...nodes);}}
        var document={addEventListener:(type,fn)=>listener=fn,createElement:tag=>new Element(tag),createTextNode:text=>({tag:"text",textContent:text}),body:{replaceChildren:page=>document.preview=page}};
        var window={location:{href:"http://test/"},scrollTo:()=>{}};
        class HTMLFormElement {constructor(path,fields){this.action=path;this.fields=fields;} querySelectorAll(){return [];}}
        class FormData {constructor(form){this.fields=form.fields;} get(key){return this.fields[key]||null;}}
        class URL {constructor(path,base){this.pathname=path;}}
        var fetch=(url,options)=>{requests.push([url,JSON.parse(options.body)]);return new Promise(()=>{});};'''
        exercises = '''
        listener({target:new HTMLFormElement('/source-check',{name:'site'}),preventDefault(){}});
        listener({target:new HTMLFormElement('/node-check',{stack:'stack'}),preventDefault(){}});
        listener({target:new HTMLFormElement('/publish-preview',{name:'site'}),preventDefault(){}});
        listener({target:new HTMLFormElement('/publish',{ticket:'123',visibility_confirmed:'yes'}),preventDefault(){}});
        listener({target:new HTMLFormElement('/publish',{ticket:'456'}),preventDefault(){}});
        listener({target:new HTMLFormElement('/config',{config:'projects: []',revision:'rev'}),preventDefault(){}});
        window.dashboardMessages={'Before publication':'Anteprima', '{label}: {revision}':'{revision} — {label}'};
        showPublicationPreview({ticket:'token',project:'<site>',destination:'ghcr.io/a/b:tag',candidate:{image:'candidate',image_id:'sha256:abc',revision:'rev',counts:{CRITICAL:1},eosl:false}});
        window.dashboardMessages['{name}: {detail}'] = 'Removed {name}';
        window.dashboardMessages['{project}: invalid image reference.'] = 'Immagine non valida per {project}.';
        window.dashboardMessages['{project}: build.{field} must be a relative path without ..'] = 'Percorso {field} non valido per {project}.';
        JSON.stringify({requests,preview:document.preview,formatted:dashboardFormat('{label}: {revision}', {label:'Source',revision:'abc'}), safe:dashboardFormat('{name}: {detail}', {name:'image',detail:'important'}), inherited:dashboardText('constructor'), translatedError:dashboardErrorMessage('site: invalid image reference.'), rawError:dashboardErrorMessage('diagnostica storica'), buildError:dashboardErrorMessage('site: build.context must be a relative path without ..')});'''
        source = (stubs + (Path(__file__).resolve().parent.parent / 'web' / 'dashboard_actions.js').read_text() + exercises).encode()
        ctx = js.JSGlobalContextCreate(None)
        script = js.JSStringCreateWithUTF8CString(source)
        value_string = None
        try:
            exception = ptr()
            value = js.JSEvaluateScript(ctx, script, None, None, 1, ctypes.byref(exception))
            value_string = js.JSValueToStringCopy(ctx, exception if exception.value else value, None)
            result = ctypes.create_string_buffer(js.JSStringGetMaximumUTF8CStringSize(value_string))
            js.JSStringGetUTF8CString(value_string, result, len(result))
            self.assertFalse(exception.value, result.value.decode())
            output = json.loads(result.value)
            self.assertEqual(output['formatted'], 'abc — Source')
            self.assertEqual(output['safe'], 'image: important')
            self.assertEqual(output['inherited'], 'constructor')
            self.assertEqual(output['translatedError'], 'Immagine non valida per site.')
            self.assertEqual(output['rawError'], 'diagnostica storica')
            self.assertEqual(output['buildError'], 'Percorso context non valido per site.')
            self.assertEqual(output["requests"], [
                ['/api/v1/project-operations', {'project': 'site', 'operation': 'source'}],
                ['/api/v1/node-checks', {'stack': 'stack'}],
                ['/api/v1/publication-previews', {'project': 'site'}],
                ['/api/v1/publications', {'ticket': '123', 'visibility_confirmed': True}],
                ['/api/v1/publications', {'ticket': '456', 'visibility_confirmed': False}],
                ['/api/v1/configuration', {'content': 'projects: []', 'revision': 'rev'}],
            ])
            def walk(node):
                yield node
                for child in node.get('children', []):
                    yield from walk(child)
            nodes = list(walk(output['preview']))
            self.assertIn('<site>', [node.get('textContent') for node in nodes])
            self.assertIn('Anteprima', [node.get('textContent') for node in nodes])
            self.assertTrue(any(node.get('name') == 'visibility_confirmed' and node.get('required') for node in nodes))
            self.assertTrue(any(node.get('name') == 'ticket' and node.get('value') == 'token' for node in nodes))
        finally:
            if value_string:
                js.JSStringRelease(value_string)
            js.JSStringRelease(script)
            js.JSGlobalContextRelease(ctx)
