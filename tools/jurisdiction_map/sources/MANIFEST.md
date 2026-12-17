# Vendored source data

**Dataset:** Natural Earth 1:10m Cultural Vectors, Admin 0 -- Countries
**Version:** 5.1.1 (per the dataset's own `VERSION.txt`, retrieved with it)
**Retrieved:** 2026-08-31, from `https://naturalearth.s3.amazonaws.com/10m_cultural/ne_10m_admin_0_countries.zip`
**Licence:** Public domain. Natural Earth places no restriction on use,
modification or redistribution and does not require attribution --
see `https://www.naturalearthdata.com/about/terms-of-use/`. This is the
gating constraint the task required be settled before writing any code: the
dataset can be handed to every operator without a licensing question.

## Why the files are vendored rather than fetched at generation time

`naturalearth.s3.amazonaws.com/10m_cultural/ne_10m_admin_0_countries.zip` is
a **mutable "current version" alias**, not an immutable release artifact --
there is no versioned URL for this dataset (Natural Earth's GitHub releases
tag source, not the packaged data zips). A generator that re-fetched this URL
on every run would have its reproducibility depend on Natural Earth never
updating the file, which is exactly the kind of externally-controlled
mutability the determinism requirement (see `../README.md`) rules out. These
five files are the unmodified contents of the zip above, byte for byte --
vendoring them removes network access from the reproducibility chain
entirely. `generate.py` reads only from this directory and touches the
network for nothing.

If Natural Earth ships a materially different countries release later and
the mapping needs to move to it, that is a new vendored copy here, a new
generation run, and a new artifact at a new URI (per `authz.MAPPING_FORMAT`,
S9.4) -- never an in-place edit of these files.

## Files and their SHA-256

```
7ce119ef6342e43cff7c0c3004e0911ab7ec1988a14734372031d2012180e7bc  ne_10m_admin_0_countries.shp
ca19ec112d054c77bc8f7ac00e3b110d5dff32cc9bcf4cd1b8b66bdd0f611d32  ne_10m_admin_0_countries.shx
c5dbd3dd5fd7e2ef49051fc88562c03819e8ea63a382642df6eadd1243bf4b49  ne_10m_admin_0_countries.dbf
a02a27b1d1982c8516d83398e85a3c8b1aef1713c13ef4d84d7bde17430c07c4  ne_10m_admin_0_countries.prj
3ad3031f5503a4404af825262ee8232cc04d4ea6683d42c5dd0a2f2a27ac9824  ne_10m_admin_0_countries.cpg
```

SHA-256 of the original upstream zip (for anyone who wants to re-fetch and
diff against a fresh download rather than trust this vendored copy):

```
ce1ac7036499a0edd641fbc093cd209a98f96a49d2eca8480aaacad35138a7f6  ne_10m_admin_0_countries.zip
```

`ne_10m_admin_0_countries.README.html` and `.VERSION.txt` from the zip are
not vendored -- they carry no data the generator reads, only the version
string already recorded above.
