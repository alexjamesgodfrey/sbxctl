from __future__ import annotations

import unittest

from sbxctl import BuiltImage, Image
from sbxctl._client import _serialize_image_arg


class ImageBuilderTests(unittest.TestCase):
    def test_from_profile_and_immutability(self) -> None:
        base = Image.from_profile()
        self.assertEqual(base.to_spec(), {})

        derived = base.apt_install("jq", "ripgrep").pip_install("numpy").workdir("/task")
        self.assertEqual(base.to_spec(), {})
        spec = derived.to_spec()
        self.assertNotIn("base", spec)
        self.assertEqual(len(spec["commands"]), 3)
        self.assertIn("apt-get install -y --no-install-recommends jq ripgrep", spec["commands"][0])
        self.assertIn("python3 -m pip install --no-cache-dir numpy", spec["commands"][1])
        self.assertEqual(spec["commands"][2], "WORKDIR /task")

    def test_from_registry_fluent_methods(self) -> None:
        img = (
            Image.from_registry("python:3.12-slim")
            .arg("DEBIAN_FRONTEND", "noninteractive")
            .shell(["/bin/bash", "-lc"])
            .uv_pip_install("pytest", extra_args=["--prerelease=allow"])
            .env(FOO="bar baz")
            .user("nobody")
            .run_commands("echo ok")
        )
        spec = img.to_spec()
        self.assertEqual(spec["base"], "python:3.12-slim")
        self.assertEqual(spec["commands"][0], "ARG DEBIAN_FRONTEND=noninteractive")
        self.assertEqual(spec["commands"][1], 'SHELL ["/bin/bash", "-lc"]')
        self.assertIn("uv pip install --system --no-cache --prerelease=allow pytest", spec["commands"][2])
        self.assertEqual(spec["commands"][3], 'ENV FOO="bar baz"')
        self.assertEqual(spec["commands"][4], "USER nobody")
        self.assertEqual(spec["commands"][5], "RUN echo ok")

    def test_validation_and_built_image(self) -> None:
        with self.assertRaises(ValueError):
            Image.from_registry("   ")
        with self.assertRaises(ValueError):
            Image.from_profile().workdir("relative/path")
        with self.assertRaises(ValueError):
            Image.from_profile().shell([])

        built = BuiltImage.from_dict({"imageId": "im-abc", "provider": "modal", "hash": "h123", "cached": True})
        self.assertEqual(built.image_id, "im-abc")
        self.assertEqual(built.provider, "modal")
        self.assertEqual(built.hash, "h123")
        self.assertTrue(built.cached)

        self.assertEqual(_serialize_image_arg(built), "im-abc")
        self.assertEqual(_serialize_image_arg("im-xyz"), "im-xyz")
        self.assertEqual(_serialize_image_arg(Image.from_registry("ubuntu:24.04")), {"base": "ubuntu:24.04"})
        self.assertIsNone(_serialize_image_arg(None))


if __name__ == "__main__":
    unittest.main()
