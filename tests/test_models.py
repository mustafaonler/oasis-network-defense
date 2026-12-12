"""Default LLM models of the explainer and the specialist.

Run:  python3 -m unittest discover -s tests -p 'test_models.py' -v
"""
import importlib
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import explainer   # noqa: E402
import specialist  # noqa: E402

DEPRECATED = "gemini-2.5-flash"     # Google shuts it down from 2026-12-01


class DefaultModels(unittest.TestCase):
    def setUp(self):
        # the explainer reads OASIS_MODEL when it is imported, so reload it without the variable
        self.env = mock.patch.dict(os.environ)
        self.env.start()
        os.environ.pop("OASIS_MODEL", None)
        importlib.reload(explainer)

    def tearDown(self):
        self.env.stop()
        importlib.reload(explainer)

    def test_gemini_default_is_not_the_deprecated_model(self):
        self.assertNotEqual(explainer.MODELS["gemini"], DEPRECATED)
        self.assertNotEqual(specialist.model_for("gemini"), DEPRECATED)

    def test_both_agents_use_the_same_gemini_default(self):
        self.assertEqual(explainer.MODELS["gemini"], specialist.model_for("gemini"))

    def test_both_agents_use_the_same_anthropic_default(self):
        self.assertEqual(explainer.MODELS["anthropic"], specialist.model_for("anthropic"))

    def test_oasis_model_overrides_the_default(self):
        os.environ["OASIS_MODEL"] = "some-other-model"
        importlib.reload(explainer)
        self.assertEqual(explainer.MODELS["gemini"], "some-other-model")
        self.assertEqual(specialist.model_for("gemini"), "some-other-model")


if __name__ == "__main__":
    unittest.main()
