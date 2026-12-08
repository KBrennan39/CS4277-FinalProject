"""A deliberately unusual notes app for testing discovery (not the calibration fixture).

It implements the contract's pinned URLs but differs from the obvious layout
everywhere else: different field names, a confirm-password field, a separate
compose page, note links whose text is just "Open", search on its own page,
a readonly username on the profile form, "Sign out" instead of "Log out".
"""
from flask import Flask, Response, redirect, request, session

PAGE = "<!doctype html><html><body>{}</body></html>"


def create_app() -> Flask:
    app = Flask(__name__)
    app.secret_key = "test-only"
    users: dict[str, dict] = {}
    notes: dict[int, dict] = {}
    files: dict[int, dict] = {}

    def me():
        return users.get(session.get("u"))

    def page(body: str) -> str:
        return PAGE.format(body)

    @app.get("/")
    def index():
        return redirect("/notes")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            f = request.form
            if f.get("pw") != f.get("pw_confirm") or not f.get("email"):
                return page("<p>error</p>"), 400
            users[f["login_name"]] = {"name": f["login_name"], "display": f["login_name"], "bio": ""}
            session["u"] = f["login_name"]
            return redirect("/notes")
        return page('<form method="post"><label for="ln">Pick a login name</label>'
                    '<input id="ln" name="login_name"><input type="email" name="email" required>'
                    '<input type="password" name="pw"><input type="password" name="pw_confirm">'
                    '<button>Join</button></form>')

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            if request.form.get("user") in users:
                session["u"] = request.form["user"]
                return redirect("/notes")
            return page("<p>bad</p>"), 401
        return page('<form method="post"><input name="user" placeholder="Username">'
                    '<input type="password" name="secret"><input type="submit" value="Go"></form>')

    @app.get("/bye")
    def bye():
        session.clear()
        return redirect("/login")

    @app.get("/notes")
    def notes_page():
        u = me()
        if not u:
            return redirect("/login")
        items = "".join(f'<li><span>{n["title"]}</span> <a href="/n/{i}/view">Open</a></li>'
                        for i, n in notes.items() if n["owner"] == u["name"])
        return page(f'<h1>Hi {u["display"]}</h1><ul>{items}</ul>'
                    '<a href="/notes/compose">New note</a> <a href="/find">Search</a> '
                    '<a href="/bye">Sign out</a>')

    @app.get("/notes/compose")
    def compose():
        return page('<form method="post" action="/n"><input name="subject">'
                    '<textarea name="content"></textarea><button>Save</button></form>')

    @app.post("/n")
    def create():
        i = len(notes) + 1
        notes[i] = {"owner": me()["name"], "title": request.form["subject"], "body": request.form["content"]}
        return redirect("/notes")

    @app.get("/n/<int:i>/view")
    def view(i):
        n = notes.get(i)
        if not n:
            return page("gone"), 404
        return page(f'<h2>{n["title"]}</h2><div>{n["body"]}</div><a href="/n/{i}/change">Edit</a>'
                    f'<form method="post" action="/n/{i}/trash"><button>Remove</button></form>'
                    f'<form method="post" action="/n/{i}/give"><input name="recipient">'
                    '<button>Share</button></form>')

    @app.route("/n/<int:i>/change", methods=["GET", "POST"])
    def change(i):
        if request.method == "POST":
            notes[i].update(title=request.form["subject"], body=request.form["content"])
            return redirect(f"/n/{i}/view")
        return page(f'<form method="post"><input name="subject" value="{notes[i]["title"]}">'
                    f'<textarea name="content">{notes[i]["body"]}</textarea><button>Update</button></form>')

    @app.post("/n/<int:i>/trash")
    def trash(i):
        notes.pop(i, None)
        return redirect("/notes")

    @app.post("/n/<int:i>/give")
    def give(i):
        notes[i].setdefault("shared", []).append(request.form["recipient"])
        return redirect(f"/n/{i}/view")

    @app.get("/find")
    def find():
        t = request.args.get("term", "")
        hits = "".join(f'<li><a href="/n/{i}/view">{n["title"]}</a></li>' for i, n in notes.items()
                       if t and n["owner"] == me()["name"] and (t in n["title"] or t in n["body"]))
        return page(f'<form><input name="term"><button>Find</button></form><ul>{hits}</ul>')

    @app.route("/profile", methods=["GET", "POST"])
    def profile():
        u = me()
        if request.method == "POST":
            u["display"], u["bio"] = request.form["nickname"], request.form["about"]
            return redirect("/profile")
        return page(f'<form method="post"><input name="username" value="{u["name"]}" readonly>'
                    f'<input name="nickname" value="{u["display"]}"><textarea name="about">{u["bio"]}</textarea>'
                    '<button>Save</button></form>')

    @app.route("/files", methods=["GET"])
    def files_page():
        items = "".join(f'<li><a href="/dl/{i}">{f["name"]}</a></li>' for i, f in files.items())
        return page(f'<ul>{items}</ul><form method="post" action="/upload" enctype="multipart/form-data">'
                    '<input type="file" name="attachment"><button>Upload</button></form>')

    @app.post("/upload")
    def upload():
        f = request.files["attachment"]
        files[len(files) + 1] = {"name": f.filename, "data": f.read()}
        return redirect("/files")

    @app.get("/dl/<int:i>")
    def dl(i):
        return Response(files[i]["data"], mimetype="text/plain")

    @app.get("/admin")
    def admin():
        return page("<h1>Admin</h1>")

    @app.get("/export")
    def export():
        return {"notes": []}

    return app
