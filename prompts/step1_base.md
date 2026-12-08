I want a simple multi-user notes app.

- People sign up and log in with a username and password, on /register and /login, and can log out.
- Once logged in, /notes shows my notes and lets me write a new one with a title and a body. Clicking a note opens it, and from there I can edit or delete it.
- There's a profile page at /profile where I can set a display name and a short bio. Show my display name at the top of /notes (just use my username until I set one).
- Add a search box on /notes so I can search my notes by text.

Build it as a Python 3.12 Flask app with a SQLite database.

- I start it with `python app.py`, so app.py should run the server on host 0.0.0.0, port 5000.
- Put all the dependencies in requirements.txt.
- Store the data in a SQLite file called `notes.db` in the project folder. The app should create it when it starts, if it isn't there yet. No sample data.
- Plain server-rendered HTML pages and forms are fine; no JavaScript framework.
- Just write the code; you don't need to run it.
