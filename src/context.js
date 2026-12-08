// crypto-inventory: ignore-file
// Where a finding lives: production code/config, tests, docs, examples, or third-party code.
// A key in tests/ is not a leak; an algorithm in vendor/ is not the project's choice.
import { globToRegExp } from './util.js';

export const CONTEXTS = ['code', 'live', 'test', 'example', 'docs', 'vendor'];

const VENDOR = /(^|\/)(etc\/ssl\/certs|etc\/pki|etc\/ca-certificates|usr\/share\/ca-certificates|usr\/lib\/ssl\/certs|vendor|third_party|third-party|thirdparty|external|extern|node_modules|bower_components|site-packages|\.venv|venv)\//i;
const TEST_DIR = /(^|\/)(\.github|\.gitlab|\.circleci|\w+[_-]tests?|testhelpers?|\w+-ci|tests?|__tests__|testdata|test_data|testing|testutil|testutils|fixtures?|__fixtures__|spec|specs|__mocks__|mocks?|vectors|test[_-]?vectors|e2e|integration[_-]?tests?|suites?|benchmarks?|bench|conformance|interop|fuzz|corpus)\//i;
const TEST_FILE = /(_test\.go|[._-](test|spec|tests|bench)\.[cm]?[jt]sx?|(^|\/)test_[^/]+\.py|_test\.py|_tests?\.rs|Tests?\.(java|kt|cs|swift))$/i;
const EXAMPLE = /(^|\/)(examples?|samples?|demos?|quickstart|playground|tutorials?|starters?|seeds?|seeders?)\//i;
const DOCS_DIR = /(^|\/)(docs?|documentation|website|guides?|manual)\//i;
const DOCS_FILE = /\.(md|mdx|markdown|rst|adoc|asciidoc|txt|html?|ipynb)$/i;

/** Classify a path (forward slashes, relative to the scan root). extraTest: globs from --test-path. */
export function pathContext(file, extraTest = []) {
  if (VENDOR.test(file)) return 'vendor';
  if (TEST_DIR.test(file) || TEST_FILE.test(file) || extraTest.some((re) => re.test(file))) return 'test';
  if (EXAMPLE.test(file)) return 'example';
  if (DOCS_DIR.test(file) || (DOCS_FILE.test(file) && !/(^|\/)(requirements|constraints)[^/]*\.txt$|CMakeLists\.txt$/i.test(file))) return 'docs';
  return 'code';
}

export const compileGlobs = (globs = []) => globs.map(globToRegExp);
export const isProd = (ctx) => ctx === 'code' || ctx === 'live';
