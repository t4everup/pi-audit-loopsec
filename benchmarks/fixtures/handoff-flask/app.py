from flask import Flask, request

app = Flask(__name__)

@app.get("/read")
def read_file():
    path = request.args.get("path")
    return open(path, "r").read()
