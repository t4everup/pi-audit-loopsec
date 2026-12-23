from flask import Flask, request

app = Flask(__name__)
MESSAGES = {"hello": "Hello", "bye": "Goodbye"}

@app.get("/message")
def message():
    key = request.args.get("key", "hello")
    return MESSAGES.get(key, "Unknown")
