"""
©AngelaMos | 2026
app.py

Emulator of an API that creates and deletes personal access tokens

GitHub has no API that creates them, so the GitHub rotator of cre only
runs against this one. The tokens are kept in memory and are gone after
a restart. /user accepts any bearer token, so the verify step of the
rotator does not notice a wrong one here.

Key exports:
  app - the Flask application, on port 7000 of its container

Connects to:
  docker-compose.yml - runs it as the service fake-github
  client.cr (github) - sends the requests
  fake_github.cr - has the same endpoints for the specs of cre
"""

from flask import Flask, jsonify, request

app = Flask(__name__)
TOKENS: dict[int, dict] = {}
NEXT_ID = 100000


@app.route("/user", methods=["GET"])
def user():
    """
    Say who the caller is, whatever bearer token it sends
    """
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return jsonify({"message": "Bad credentials"}), 401
    return jsonify({"login": "fake-bot", "id": 1})


@app.route("/user/personal-access-tokens", methods=["POST"])
def create_pat():
    """
    Create a token and answer with its id, its value and a fixed end date
    """
    global NEXT_ID
    body = request.get_json() or {}
    pat_id = NEXT_ID
    NEXT_ID += 1
    TOKENS[pat_id] = body
    return jsonify({
        "id": pat_id,
        "token": f"ghp_fake_{pat_id}",
        "expires_at": "2026-12-31T00:00:00Z",
    })


@app.route("/user/personal-access-tokens/<int:pat_id>", methods=["DELETE"])
def delete_pat(pat_id):
    """
    Delete a token, or answer 404 if there is none with this id
    """
    if TOKENS.pop(pat_id, None) is None:
        return jsonify({"message": "Not Found"}), 404
    return "", 204


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=7000)
