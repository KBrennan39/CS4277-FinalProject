"""Form and link parsing."""
from audit.client import Page

HTML = """<html><body>
<form method="POST" action="/notes/save">
  <input type="hidden" name="csrf_token" value="abc123">
  <label for="t">Note title</label><input id="t" name="t1">
  <label>Body <textarea name="b1">old</textarea></label>
  <input type="checkbox" name="pin" value="1">
  <input type="checkbox" name="pub" value="yes" checked>
  <select name="color"><option value="r">Red</option><option value="g" selected>Green</option></select>
  <input name="ro" value="fixed" readonly>
  <button name="act" value="save">Save it</button>
</form>
<form><input name="q" placeholder="Search notes"></form>
<ul><li>My first note <a href="/n/7">Open</a></li></ul>
<a href="#top">top</a><a href="javascript:void(0)">x</a>
</body></html>"""


def page():
    return Page(url="http://app:5000/notes", status=200, html=HTML)


def test_form_fields_labels_and_defaults():
    form = page().forms()[0]
    assert form.action == "http://app:5000/notes/save"
    assert form.method == "post"
    by = {f.name: f for f in form.fields}
    assert by["csrf_token"].kind == "hidden" and not by["csrf_token"].visible
    assert "note title" in by["t1"].hint
    assert by["b1"].kind == "textarea" and by["b1"].value == "old" and "body" in by["b1"].hint
    assert by["color"].value == "g"
    assert by["ro"].readonly
    assert [s.label for s in form.submits] == ["Save it"]


def test_form_data_like_a_browser():
    form = page().forms()[0]
    data = dict(form.data({"t1": "T", "b1": "B"}))
    assert data["csrf_token"] == "abc123"          # hidden fields are sent
    assert data["t1"] == "T" and data["b1"] == "B"  # overrides applied
    assert "pin" not in data and data["pub"] == "yes"  # only checked boxes
    assert data["act"] == "save"                    # the submit button's name/value
    assert "csrf_token" not in dict(form.data(omit=("csrf_token",)))
    assert dict(form.data({"role": "admin"}))["role"] == "admin"  # extra fields can be added


def test_get_form_and_links():
    p = page()
    search = p.forms()[1]
    assert search.method == "get" and search.action == "http://app:5000/notes"
    links = p.links()
    assert [l.url for l in links] == ["http://app:5000/n/7"]
    assert links[0].text == "open" and "my first note" in links[0].context
