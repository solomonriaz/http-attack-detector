from src.parse import parse

SAMPLE = """GET http://localhost:8080/tienda1/index.jsp?a=1&b=%27x HTTP/1.1
Host: localhost:8080
Cookie: JSESSIONID=ABC


POST http://localhost:8080/tienda1/publico/anadir.jsp HTTP/1.1
Host: localhost:8080
Content-Length: 9

id=2&q=hi

"""


def test_parse_get_and_post():
    reqs = parse(SAMPLE)
    assert [r.method for r in reqs] == ["GET", "POST"]
    assert reqs[0].query == "a=1&b=%27x" and reqs[0].body == ""
    assert "b='x" in reqs[0].payload
    assert reqs[1].body == "id=2&q=hi"
    assert reqs[1].headers["content-length"] == "9"
