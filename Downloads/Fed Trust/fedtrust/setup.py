"""Setup script for FedTrust."""

from setuptools import setup, find_packages

setup(
    name="fedtrust",
    version="1.0.0",
    description="Rule-based trust-gap detection for AWS-GCP federated identity configurations",
    author="Arpit Ahlawat",
    package_dir={"": "src"},
    packages=find_packages(where="src"),
    python_requires=">=3.10",
    entry_points={
        "console_scripts": [
            "fedtrust=fedtrust.__main__:main",
        ],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Topic :: Security",
    ],
)
