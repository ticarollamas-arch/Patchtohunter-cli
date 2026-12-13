"""Language detection and project markers."""
from __future__ import annotations

from pathlib import Path

LANG_BY_EXT = {
    ".py": "Python", ".pyi": "Python",
    ".go": "Go",
    ".rs": "Rust",
    ".c": "C", ".h": "C",
    ".cc": "C++", ".cpp": "C++", ".cxx": "C++", ".hpp": "C++", ".hh": "C++", ".hxx": "C++",
    ".java": "Java",
    ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".mts": "TypeScript",
    ".cs": "C#",
    ".kt": "Kotlin", ".kts": "Kotlin",
    ".swift": "Swift",
    ".rb": "Ruby", ".rake": "Ruby",
    ".php": "PHP",
    ".yaml": "YAML", ".yml": "YAML", ".json": "JSON", ".toml": "TOML",
    ".sh": "Shell", ".bash": "Shell",
    ".xml": "XML", ".gradle": "Gradle", ".tf": "Terraform",
}
SPECIAL_NAMES = {"Dockerfile": "Dockerfile", "Containerfile": "Dockerfile", "Makefile": "Makefile",
                 "Jenkinsfile": "Groovy", "Gemfile": "Ruby", "Rakefile": "Ruby"}
CODE_LANGS = {"Python", "Go", "Rust", "C", "C++", "Java", "JavaScript", "TypeScript", "C#", "Kotlin",
              "Swift", "Ruby", "PHP"}
CONFIG_LANGS = {"YAML", "JSON", "TOML", "Dockerfile", "Shell", "XML", "Terraform", "Gradle", "Makefile"}

BUILD_MARKERS = {
    "go.mod": "Go modules", "Cargo.toml": "Cargo", "package.json": "npm/Node",
    "pyproject.toml": "Python (pyproject)", "setup.py": "Python (setuptools)",
    "requirements.txt": "Python (pip)", "pom.xml": "Maven", "build.gradle": "Gradle",
    "build.gradle.kts": "Gradle (Kotlin)", "CMakeLists.txt": "CMake", "Makefile": "Make",
    "meson.build": "Meson", "BUILD.bazel": "Bazel", "WORKSPACE": "Bazel", "BUILD.gn": "GN (Chromium)",
    "DEPS": "gclient (Chromium)", "moz.build": "Mozilla build", "mach": "Mozilla mach",
    "Gemfile": "Bundler", "composer.json": "Composer", "Package.swift": "SwiftPM",
    "configure.ac": "Autotools",
}

# projects too large to build/index entirely on a 4 GB laptop
HUGE_PROJECTS = {
    "chromium": ["BUILD.gn", "DEPS", "chrome"],
    "firefox": ["moz.build", "mach", "browser"],
    "kubernetes": ["go.mod", "pkg/kubelet", "cmd/kubelet"],
    "linux": ["Kbuild", "kernel", "arch"],
}


def detect_language(path: Path) -> str:
    if path.name in SPECIAL_NAMES:
        return SPECIAL_NAMES[path.name]
    if path.name.endswith(".csproj"):
        return "XML"
    return LANG_BY_EXT.get(path.suffix.lower(), "Other")


def is_test_file(rel: str) -> bool:
    r = "/" + rel.replace("\\", "/").lower().lstrip("/")
    name = r.rsplit("/", 1)[-1]
    if name in ("conftest.py", "testutils.py", "test_helpers.py"):
        return True
    return ("/test/" in r or "/tests/" in r or "/testdata/" in r or "/__tests__/" in r
            or name.startswith("test_") or name.endswith(("_test.go", "_test.py", ".test.js", ".test.ts",
                                                          ".spec.js", ".spec.ts", "test.java", "_spec.rb")))
