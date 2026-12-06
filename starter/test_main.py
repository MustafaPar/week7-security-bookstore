import importlib

from fastapi.testclient import TestClient

import main
from main import app

client = TestClient(app)


def test_search_books():
    r = client.get("/books", params={"q": "Python"})
    assert r.status_code == 200
    assert any("Python" in b["title"] for b in r.json())


def test_get_book():
    r = client.get("/books/1")
    assert r.status_code == 200
    assert "title" in r.json()


def test_add_and_list_reviews():
    client.post("/reviews", json={"book_id": 1, "text": "Great read"})
    r = client.get("/reviews/1")
    assert r.status_code == 200
    assert "Great read" in r.json()


def test_search_books_rejects_sql_injection():
    all_books = client.get("/books").json()
    assert len(all_books) > 1
    r = client.get("/books", params={"q": "' OR '1'='1"})
    assert r.status_code == 200
    assert r.json() == []


def test_secrets_are_read_from_environment(monkeypatch):
    monkeypatch.setenv("BOOKSTORE_API_KEY", "test-api-key")
    monkeypatch.setenv("BOOKSTORE_ADMIN_TOKEN", "test-admin-token")
    importlib.reload(main)
    assert main.API_KEY == "test-api-key"
    assert main.SECRET_TOKEN == "test-admin-token"

    monkeypatch.delenv("BOOKSTORE_API_KEY")
    monkeypatch.delenv("BOOKSTORE_ADMIN_TOKEN")
    importlib.reload(main)
    assert main.API_KEY is None
    assert main.SECRET_TOKEN is None
