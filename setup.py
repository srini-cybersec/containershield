"""Setup configuration for ContainerShield."""

from pathlib import Path

from setuptools import find_packages, setup

long_description = Path("README.md").read_text(encoding="utf-8")

setup(
    name="containershield",
    version="1.0.0",
    description="Offline static security scanner for Dockerfiles, "
    "Docker Compose files, and Kubernetes manifests.",
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="srini-cybersec",
    url="https://github.com/srini-cybersec/containershield",
    license="MIT",
    packages=find_packages(include=["src", "src.*"]),
    python_requires=">=3.11",
    install_requires=[
        "click>=8.1,<9",
        "rich>=13.0,<14",
        "PyYAML>=6.0,<7",
        "Jinja2>=3.1,<4",
    ],
    entry_points={
        "console_scripts": [
            "containershield=src.main:main",
        ],
    },
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Environment :: Console",
        "Intended Audience :: Developers",
        "Intended Audience :: System Administrators",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Topic :: Security",
        "Topic :: Software Development :: Quality Assurance",
    ],
    keywords="security docker kubernetes cis-benchmark sast devsecops sarif",
)
