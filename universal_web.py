"""Request protection for the web GUI."""
from urllib.parse import urlsplit

LOCAL = {"localhost", "127.0.0.1", "::1"}

def register(app):
    from flask import abort, redirect, request

    @app.before_request
    def local_only():
        """The GUI can read files and start programs, so refuse requests that another web site made the browser send."""
        if urlsplit("//" + request.host).hostname not in LOCAL: abort(403)
        o = request.headers.get("Origin")
        if o and urlsplit(o).netloc != request.host: abort(403)
        if not o and request.headers.get("Sec-Fetch-Site", "none") not in ("none", "same-origin") and request.path != "/": abort(403)

    @app.route("/universal")
    def universal_page(): return redirect("/")          # old bookmark: there is one analysis page now
