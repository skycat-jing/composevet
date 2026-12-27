import unittest

from composevet.yamlmini import YamlError, parse_yaml


class YamlParserTests(unittest.TestCase):
    def test_compose_shape(self):
        text = (
            "services:\n  web:\n    image: nginx:1.27\n    environment:\n"
            "      - MODE=prod\n      - DEBUG\n    ports:\n      - '80:80'\n"
        )
        docs = parse_yaml(text)
        web = docs[0]["services"]["web"]
        self.assertEqual(web["image"], "nginx:1.27")
        self.assertEqual(web["environment"], ["MODE=prod", "DEBUG"])
        self.assertEqual(web["ports"], ["80:80"])

    def test_inline_list_and_comments(self):
        docs = parse_yaml('cap_add: ["NET_ADMIN"] # added\n# note\nuser: "1000"\n')
        self.assertEqual(docs[0]["cap_add"], ["NET_ADMIN"])
        self.assertEqual(docs[0]["user"], "1000")

    def test_multi_document(self):
        docs = parse_yaml("---\nname: a\n---\nname: b\n")
        self.assertEqual([d["name"] for d in docs], ["a", "b"])

    def test_tab_indentation_is_rejected(self):
        with self.assertRaises(YamlError):
            parse_yaml("services:\n\tweb:\n")

    def test_bad_line_is_rejected(self):
        with self.assertRaises(YamlError):
            parse_yaml("services:\n  just a word\n")


if __name__ == "__main__":
    unittest.main()
