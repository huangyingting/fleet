#!/usr/bin/env bash
# Fetch the external conformance suites used by the `ext_*` test runners
# (crates/*/tests/ext_*.rs) into $WAFI_TEST_DATA (default
# ~/wafi-work/testdata), each at a pinned commit or URL whose SHA-256 is
# checked before anything is extracted. Idempotent: a suite whose stamp file
# matches its pin is skipped, so CI can cache the directory and rerun this.
#
#   scripts/testdata/fetch.sh            # every suite
#   scripts/testdata/fetch.sh json yaml  # only the named suites
#
# GitHub archive tarballs (codeload) are byte-stable for a commit, so they are
# pinned by commit and checksum. Only the parts the runners read are kept.
set -euo pipefail

DEST=${WAFI_TEST_DATA:-$HOME/wafi-work/testdata}
mkdir -p "$DEST"
DL=$(mktemp -d "${TMPDIR:-/tmp}/wafi-testdata.XXXXXX")
trap 'rm -rf "$DL"' EXIT

check() { # file sha256
	local got
	got=$(sha256sum "$1" | cut -c1-64)
	if [[ $got != "$2" ]]; then
		echo "fetch.sh: checksum mismatch for $1: got $got, want $2" >&2
		exit 1
	fi
}

fresh() { # name pin -> 0 when already fetched at this pin
	[[ -f $DEST/$1/.pin && $(cat "$DEST/$1/.pin") == "$2" ]]
}

stamp() { # name pin
	echo "$2" >"$DEST/$1/.pin"
	echo "fetch.sh: $1 @ $2"
}

# github name owner/repo commit sha256 [path...]
# Extracts the listed repo-relative paths (default: all) into $DEST/name.
github() {
	local name=$1 repo=$2 commit=$3 sum=$4
	shift 4
	fresh "$name" "$repo@$commit" && return 0
	local tgz=$DL/$name.tgz top
	curl -sSfL --retry 3 -o "$tgz" "https://codeload.github.com/$repo/tar.gz/$commit"
	check "$tgz" "$sum"
	top="${repo#*/}-$commit"
	rm -rf "${DEST:?}/$name" && mkdir -p "$DEST/$name"
	tar xzf "$tgz" -C "$DEST/$name" --strip-components=1 \
		--no-same-owner --no-same-permissions "${@/#/$top/}"
	stamp "$name" "$repo@$commit"
}

# url name file url sha256 -- a single file into $DEST/name/file.
url() {
	local name=$1 file=$2 src=$3 sum=$4
	if [[ -f $DEST/$name/$file ]] && sha256sum "$DEST/$name/$file" | grep -q "^$sum "; then
		return 0
	fi
	mkdir -p "$(dirname "$DEST/$name/$file")"
	curl -sSfL --retry 3 -o "$DL/file" "$src"
	check "$DL/file" "$sum"
	mv "$DL/file" "$DEST/$name/$file"
	echo "fetch.sh: $name/$file"
}

WPT=https://raw.githubusercontent.com/web-platform-tests/wpt/078ddfbdf50e1444e3de9f3f47de93bee84e28c0

suite_json() { # nst/JSONTestSuite, MIT
	github jsontestsuite nst/JSONTestSuite 1ef36fa01286573e846ac449e8683f8833c5b26a \
		32ab2fb37cc26679dbd9164dbb7053bcef10134643d53cb0cef45de7680dcdcc \
		LICENSE test_parsing test_transform
}

suite_modsecurity() { # owasp-modsecurity/ModSecurity v3.0.19, Apache-2.0
	github modsecurity owasp-modsecurity/ModSecurity 3e7c72a5da28805b9b39b1f08da86eebe4b48aa1 \
		3faf3b0d6ca50d636622548f9152b257aa4063eb315ff668c68db40ab4570294 \
		LICENSE test/test-cases unicode.mapping modsecurity.conf-recommended
	# v3.0.14's regression suite too: a failure there is a long-standing
	# gap, one only in v3.0.19's comes from a recent upstream change.
	github modsecurity-v3.0.14 owasp-modsecurity/ModSecurity \
		a555e5a44573e50f04ad997b3b24c214c42f8e29 \
		96b8aa5c98102a855727a6e160fcfea629337476a54a4aa70fa60f3db98149c0 \
		LICENSE test/test-cases/regression test/test-cases/data modsecurity.conf-recommended
	# Its operator/transformation unit tests (a submodule at this commit; no
	# licence file of its own, converted from ModSecurity's Apache-2.0 tests).
	github secrules-language-tests owasp-modsecurity/secrules-language-tests \
		f73c73027ef49ccf99c7911744929a71d15ff419 \
		a3b33d6708ca94160ee3cbc362c3f9c0ea6471d46d7a1fd10490a18f8dd9085e \
		README.md operators transformations
}

suite_libinjection() { # libinjection v4.0.2 (the version wafi-modsec ports), BSD-3-Clause
	github libinjection libinjection/libinjection 7244a1e3c633ea13b3c89d2f670da25789e152fc \
		ebf76cda88341f32dc985af7da9fa627ebd1d12df332e8523ac60b463c5fbec7 \
		COPYING tests data
}

suite_test262() { # tc39/test262, BSD-3-Clause
	github test262 tc39/test262 3bdf15a6e251c469fea90cc613486b84272785a7 \
		85e9e9fecb4ccfcb45271d563a928643750b6b6a556a97d8571f934999956dd6 \
		LICENSE test/built-ins/RegExp test/language/literals/regexp test/annexB/language/literals/regexp
}

suite_maxmind() { # maxmind/MaxMind-DB, Apache-2.0 OR MIT
	github maxmind-db maxmind/MaxMind-DB 139cf97d91ce0580741f7466a7eb34acc83ae940 \
		9118034d46c42a08e23a9a9fd3768973540ddea7d0ed0fd5fe4ba84c8783194b \
		LICENSE-APACHE LICENSE-MIT test-data source-data bad-data
}

suite_yaml() { # yaml/yaml-test-suite release data-2022-01-17, MIT
	github yaml-test-suite yaml/yaml-test-suite 6e6c296ae9c9d2d5c4134b4b64d01b29ac19ff6f \
		cc4a08f9ccc1cb2e66f32b3f1192bf1f07b3175682bbb715bf709bafa70322d4
}

suite_html() { # html5lib-tests (MIT) and the WHATWG entity table (CC-BY 4.0); reference only
	# (t:htmlEntityDecode follows ModSecurity v3, not the HTML tokenizer)
	github html5lib-tests html5lib/html5lib-tests c5495c539ca8a79c3c5107f5f14010bcff9a35d5 \
		b900a3c3c4b942498a8d272aebef3c113b81b2f5c4ba36eb0333a642e937f622 \
		LICENSE tokenizer
	url whatwg entities.json https://html.spec.whatwg.org/entities.json \
		d741d877ac77c4194c4ad526b5b4a19aef8dfe411ab840a466891cdbb9f362e6
}

suite_wpt() { # web-platform-tests, BSD-3-Clause
	url wpt LICENSE.md $WPT/LICENSE.md 5fac07febb0e2a97fb0d7b0def149ec08b642e1ba4b9c345283ab1cbd2af6570
	url wpt toascii.json $WPT/url/resources/toascii.json \
		644eba9d5b593df8095cfa307222f3014542ff9cc02d555f8e5660059d80470f
	url wpt urltestdata.json $WPT/url/resources/urltestdata.json \
		3a3b289969b327a7801c62cc05001a441bb4b8acd64ef33c4b8b761f04640af3
	url wpt base64.json $WPT/fetch/data-urls/resources/base64.json \
		0cdb75b4fcc46e4a6caa0e3b0005157a0d0be03e00bcf7b7054a045b1267568d
	url wpt urlencoded-parser.any.js $WPT/url/urlencoded-parser.any.js \
		9d3514f33a6bce8ab4d0163a77d79f0231ef30239ca237cf75f9e206a8b0c3e8
}

suite_rfc() { # RFC 3492 (Punycode samples, section 7.1) and RFC 1321 (MD5 suite, A.5)
	url rfc rfc3492.txt https://www.rfc-editor.org/rfc/rfc3492.txt \
		d1848b1b4f01e20708a64f42394e5f4b840141935bed7f09ad7baeb6693b8772
	url rfc rfc1321.txt https://www.rfc-editor.org/rfc/rfc1321.txt \
		284a79d148400d9cd2a423211d1103b5cef0fb9256a4cbe6d7ebe5197c3149dd
}

suite_cavp() { # NIST CAVP SHA byte-oriented vectors (public domain); keeps SHA-1 only
	local pin=929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8
	fresh nist-cavp "$pin" && return 0
	curl -sSfL --retry 3 -o "$DL/sha.zip" \
		https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip
	check "$DL/sha.zip" "$pin"
	rm -rf "${DEST:?}/nist-cavp" && mkdir -p "$DEST/nist-cavp"
	unzip -q -j "$DL/sha.zip" 'shabytetestvectors/SHA1*.rsp' -d "$DEST/nist-cavp"
	stamp nist-cavp "$pin"
}

suite_hiredis() { # redis/hiredis reply-parser tests, BSD-3-Clause; the reference
	# for the cases tests/ext_protocols.rs writes out
	github hiredis redis/hiredis 19a4db2a35f566e1d3f515b11d031020e090bd2f \
		34b1168b83f3fc8426dde6c2dcaad7039a3316f8c26f57595448695bbba5d48b \
		COPYING test.c
}

suite_safetensors() { # huggingface/safetensors, Apache-2.0; the reference for the
	# files tests/ext_safetensors.rs crafts
	github safetensors huggingface/safetensors 82651113813c334ef323ff567dc0373a78f84253 \
		e7739d39ea48d12e3cf1c668061fd9061bfb7ed13ac530341a239856e546c80f \
		LICENSE safetensors/src
}

ALL=(json modsecurity libinjection test262 maxmind yaml html wpt rfc cavp hiredis safetensors)
for s in "${@:-${ALL[@]}}"; do
	"suite_$s"
done
