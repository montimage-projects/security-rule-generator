# Third-party tool sources (not committed)

The generator image copies these upstream attack-tool sources from this directory. They are third-party code, and some have no stated license, so they are **not committed**. Download each one from its upstream into this directory and check its sha256 before you build the image (`docker build` fails if a file is missing).

| File | Upstream | sha256 |
|---|---|---|
| dnsdrdos.c | dnsdrdos by nullsecurity (noptrix), via the github.com/rodarima/lsi mirror | `7be16c76bc50e0af17b21f118fbb3b1ea2b08b93b013a433d54cec209c969b5a` |
| goldeneye.py | https://github.com/jseidl/GoldenEye | `97eafe32fb3b154718fd0318fd124e956d644d8e4fecf6922be84d9afbd62e97` |
| hulk.py | https://github.com/grafov/hulk | `9c99990392dc5553530f22c5be69660d4fae380135afb7a0d4504f6a5347ade3` |
| pig.py | https://github.com/kamorin/DHCPig (commit in pig.py.commit) | `0693abc917da82046c0b5687b460ad01eca5685b3dec060413c62b3a9e2beae6` |
| slowloris.pl | https://github.com/llaera/slowloris.pl | `f60a075091144a9da0dfb8cec00e70f407fdfddb13cce0b95e9a7dc4b2e78b24` |
| slowloris.py | https://github.com/gkbrk/slowloris | `89707478b54e35b76b9ef2f43b897713ddd1e425db3bcc8cbbdc5b210b61d9d8` |

`pig.py.commit` (kept) records the DHCPig commit that was used. `hulk3.py` (kept, written in this run) is a Python 3 port of HULK's request loop that follows the original source; it is labelled as such in the trace provenance.

Check the files with: `shasum -a 256 -c SHA256SUMS.thirdparty`
