from flask import Flask, jsonify, request

app = Flask(__name__)

store = {}
next_id = 0


@app.route("/", methods=["GET"])
def index():
    return jsonify(), 200


@app.route("/echo", methods=["GET"])
def echo():
    msg = request.args.get("msg", "")
    return jsonify(msg=msg), 200


@app.route("/notes", methods=["POST"])
def post_note():
    global next_id

    if request.mimetype != "application/json":
        return jsonify(), 415

    data = request.get_json()

    if not isinstance(data, dict) or not isinstance(data.get("text"), str):
        return jsonify(), 400

    note_id = next_id
    next_id += 1

    store[note_id] = data["text"]

    return jsonify(id=note_id), 201


@app.route("/notes/<int:note_id>", methods=["GET"])
def get_note(note_id):
    if note_id not in store:
        return jsonify(), 404

    return jsonify(id=note_id, text=store[note_id]), 200


@app.route("/notes/<int:note_id>", methods=["DELETE"])
def delete_note(note_id):
    if note_id not in store:
        return jsonify(), 404

    del store[note_id]

    return "", 204


def main():
    app.run(host="0.0.0.0", port=8080)


if __name__ == "__main__":
    main()
