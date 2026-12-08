"""Discovery against an app whose layout differs from the obvious one everywhere it can."""
import pytest

from audit.client import Client, Page
from audit.discovery import App, DiscoveryMap
from audit.model import FeatureMissing, Inconclusive


def app_for(url, actor="alice"):
    return App(Client(url, actor), DiscoveryMap())


def test_register_and_login(odd_app):
    a = app_for(odd_app)
    a.register("alice", "pw-1")
    assert a.logged_in()
    a.logout()
    assert not a.logged_in()
    a.login("alice", "pw-1")
    assert a.logged_in()
    whats = [e["what"] for e in a.dmap.entries]
    assert "register_form" in whats and "login_form" in whats and "logout" in whats


def test_note_lifecycle(odd_app):
    a = app_for(odd_app)
    a.register("alice", "pw")
    url = a.create_note("vdmtitle1", "vdmbody1")
    assert url.endswith("/n/1/view")          # found via the row text, link text is just "Open"
    a.edit_note(url, "vdmtitle2", "vdmbody2")  # edit form is on a linked page
    assert "vdmbody2" in a.c.get(url).text
    a.delete_note(url)
    assert a.c.get(url).status == 404


def test_share_profile_search(odd_app):
    a = app_for(odd_app)
    a.register("alice", "pw")
    url = a.create_note("vdmshare", "vdmsharebody")
    form, field = a.find_share_form(url)
    assert field.name == "recipient"
    pform, display, bio = a.find_profile_form()
    assert display.name == "nickname" and bio.name == "about"  # not the readonly username
    a.set_profile(display="Ally", bio="hello")
    assert "Hi Ally" in a.c.get("/notes").text
    sform, sfield = a.find_search_form()       # search lives on a page linked from /notes
    assert sfield.name == "term"
    assert "vdmshare" in a.search("vdmsharebody").text


def test_upload(odd_app):
    a = app_for(odd_app)
    a.register("alice", "pw")
    url = a.upload("vdmfile.txt", b"vdmcontent")
    assert url.endswith("/dl/1")


def test_missing_and_inconclusive(odd_app):
    a = app_for(odd_app)
    with pytest.raises(FeatureMissing):
        a.pinned("/does-not-exist", "nothing")
    no_password = Page(url=odd_app, status=200, html="<form><input name='x'></form>")
    with pytest.raises(Inconclusive):
        a.auth_form(no_password, "login")
