from setuptools import find_packages, setup

setup(
    name="mutt-oauth2-keyring",
    description="Mutt Oauth2 helper using system keyring as backend storage",
    author="Benjamin Collet",
    author_email="benjamin@collet.eu",
    packages=find_packages(),
    #long_description=open("README.md").read(),
    #long_description_content_type="text/markdown",
    install_requires=["keyring", "pydantic-settings", "PyYAML", "qrcode"],
    keywords=["mutt", "oauth2", "mail"],
    version="0.0.1",
    classifiers=[
        "Intended Audience :: Developers",
        "Development Status :: 3 - Alpha",
        "Programming Language :: Python :: 3",
    ],
    entry_points={
        "console_scripts": [
            "mutt-oauth2-keyring = mutt_oauth2_keyring.cli:main",
        ],
    },
)
