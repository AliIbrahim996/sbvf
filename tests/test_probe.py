"""Detection probe: five end-to-end cases a buyer demo would try, plus controls.

Each case writes a tiny project to a temp folder and scans it through the public
``scan_path`` entry point (not the analyzer classes), so it exercises framework
detection, the lexer, taint propagation and reporting together. This is the
regression probe from the reviewer's status check; the CI recall gate runs it, so a
change that stops finding an obvious injection fails the build.

Each positive case names the improvement it guards. The negative controls make sure
"found everything" is not bought by flagging everything.
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sbvf.sast import scan_path                                   # noqa: E402


def _scan(files):
    """Scan a project made of ``{relative path: source}``; return its findings."""
    with tempfile.TemporaryDirectory() as root:
        for rel, src in files.items():
            path = os.path.join(root, *rel.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(src)
        return scan_path(root)["findings"]


def _vulns(findings):
    return {f["vuln"] for f in findings}


class TestDetectionProbe(unittest.TestCase):
    def test_1_wrong_class_sanitizer_still_reported_php(self):
        # htmlspecialchars() stops XSS, not SQL injection (improvement 4.1).
        found = _scan({"vuln.php": (
            "<?php\n"
            "$id = htmlspecialchars($_GET['id']);\n"
            "$res = mysqli_query($conn, \"SELECT * FROM t WHERE id=\" . $id);\n")})
        self.assertIn("sqli", _vulns(found))

    def test_2_injection_through_a_python_helper(self):
        # user input returned by one function, queried in another (improvement 4.2).
        found = _scan({"app.py": (
            "from django.http import HttpResponse\n"
            "def get_id(request):\n"
            "    return request.GET['id']\n"
            "def view(request):\n"
            "    uid = get_id(request)\n"
            "    cursor.execute('SELECT * FROM t WHERE id=' + uid)\n"
            "    return HttpResponse('ok')\n")})
        self.assertIn("sqli", _vulns(found))

    def test_3_php_helper_with_connection_first(self):
        # query($db, $sql) shape: the tainted value is NOT the first parameter
        # (improvement 4.2, the gap the reviewer found).
        found = _scan({"db.php": (
            "<?php\n"
            "function q($c, $v) { mysqli_query($c, \"SELECT \" . $v); }\n"
            "q($conn, $_GET['a']);\n")})
        self.assertIn("sqli", _vulns(found))

    def test_4_flask_query_parameter(self):
        # Flask request.args into a query (improvement 4.5).
        found = _scan({"app.py": (
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.route('/user')\n"
            "def user():\n"
            "    name = request.args.get('name')\n"
            "    cur.execute(\"SELECT * FROM users WHERE name='\" + name + \"'\")\n"
            "    return 'ok'\n")})
        self.assertIn("sqli", _vulns(found))

    def test_5_laravel_request_input(self):
        # $request->input() recovered as a source in a Laravel controller (4.5).
        found = _scan({"app/Http/Controllers/UserController.php": (
            "<?php\n"
            "namespace " r"App\Http\Controllers" ";\n"
            "use " r"Illuminate\Http\Request" ";\n"
            "use " r"Illuminate\Support\Facades\DB" ";\n"
            "class UserController extends Controller {\n"
            "    public function show(Request $request) {\n"
            "        return DB::select(\"select * from users where id = \" . $request->input('id'));\n"
            "    }\n"
            "}\n")})
        self.assertIn("sqli", _vulns(found))

    def test_6_yii1_request_source(self):
        # Yii 1 Yii::app()->request->getParam() into a query (status check 1.3 A).
        found = _scan({"controllers/SiteController.php": (
            "<?php\n"
            "class SiteController extends CController {\n"
            "  public function actionView() {\n"
            "    $id = Yii::app()->request->getParam('id');\n"
            "    Yii::app()->db->createCommand(\"select * from t where id=\" . $id);\n"
            "  }\n"
            "}\n")})
        self.assertIn("sqli", _vulns(found))

    def test_7_yii1_activerecord_dynamic_condition(self):
        # Car::model()->findAll("n=" . $_GET['n']) (status check 1.3 A).
        found = _scan({"model.php": (
            "<?php\nCar::model()->findAll(\"n=\" . $_GET['n']);\n")})
        self.assertIn("sqli", _vulns(found))

    def test_8_foreach_over_request_array(self):
        # foreach ($_POST['ids'] as $i) { ... $i ... } (status check 1.3 A).
        found = _scan({"loop.php": (
            "<?php\n"
            "foreach ($_POST['ids'] as $i) {\n"
            "  mysqli_query($c, \"select * from t where id=\" . $i);\n"
            "}\n")})
        self.assertIn("sqli", _vulns(found))

    def test_9_yii1_getQuery_inline(self):
        # Row 2: the source is inline in the sink argument (status check 1.3 A).
        found = _scan({"q.php": (
            "<?php\n"
            "Yii::app()->db->createCommand("
            "\"select * from t where id=\" . Yii::app()->request->getQuery('id'));\n")})
        self.assertIn("sqli", _vulns(found))

    def test_10_cdbcriteria_condition_and_addcondition(self):
        # Row 3: both CDbCriteria forms (status check 1.3 A).
        prop = _scan({"c1.php": (
            "<?php\n$c = new CDbCriteria;\n$c->condition = \"n=\" . $_GET['n'];\n")})
        self.assertIn("sqli", _vulns(prop))
        add = _scan({"c2.php": (
            "<?php\n$c = new CDbCriteria;\n$c->addCondition(\"n=\" . $_GET['n']);\n")})
        self.assertIn("sqli", _vulns(add))

    def test_11_php_file_read_path_traversal(self):
        # 1.3 B: a tainted path into a file read.
        found = _scan({"dl.php": "<?php readfile('files/' . $_GET['name']);\n"})
        self.assertIn("path_traversal", _vulns(found))

    def test_12_php_file_write_path_traversal(self):
        found = _scan({"w.php": "<?php file_put_contents($_POST['dest'], 'data');\n"})
        self.assertIn("path_traversal", _vulns(found))

    def test_13_php_open_redirect_location_header(self):
        found = _scan({"go.php": "<?php header('Location: ' . $_GET['next']);\n"})
        self.assertIn("open_redirect", _vulns(found))


class TestProbeControls(unittest.TestCase):
    """The safe twins: the probe must not pass by reporting everything."""

    def test_parameterized_python_query_is_clean(self):
        found = _scan({"app.py": (
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.route('/user')\n"
            "def user():\n"
            "    name = request.args.get('name')\n"
            "    cur.execute('SELECT * FROM users WHERE name = %s', (name,))\n"
            "    return 'ok'\n")})
        self.assertNotIn("sqli", _vulns(found))

    def test_clean_reassignment_kills_taint_php(self):
        # the variable is overwritten with a constant before it reaches the sink (4.4)
        found = _scan({"safe.php": (
            "<?php\n"
            "$id = $_GET['id'];\n"
            "$id = 5;\n"
            "$res = mysqli_query($conn, \"SELECT * FROM t WHERE id=\" . $id);\n")})
        self.assertNotIn("sqli", _vulns(found))

    def test_integer_cast_is_clean_php(self):
        found = _scan({"safe.php": (
            "<?php\n"
            "$id = (int) $_GET['id'];\n"
            "$res = mysqli_query($conn, \"SELECT * FROM t WHERE id=\" . $id);\n")})
        self.assertNotIn("sqli", _vulns(found))

    # --- Yii false positives the reviewer flagged as High (status check 1.3 C) ---

    def test_chtml_encode_is_not_xss(self):
        # CHtml::encode() is Yii 1's htmlspecialchars — echoing its result is safe.
        found = _scan({"view.php": (
            "<?php\n"
            "echo CHtml::encode($_GET['a']);\n")})
        self.assertNotIn("xss", _vulns(found))

    def test_chtml_hiddenfield_is_not_xss(self):
        # CHtml::hiddenField() HTML-encodes its value attribute.
        found = _scan({"view.php": (
            "<?php\n"
            "echo CHtml::hiddenField('a', $_GET['a']);\n")})
        self.assertNotIn("xss", _vulns(found))

    def test_cactiveform_validate_is_not_xss(self):
        # CActiveForm::validate() returns a JSON string, safe to echo.
        found = _scan({"view.php": (
            "<?php\n"
            "echo CActiveForm::validate($_POST['x']);\n")})
        self.assertNotIn("xss", _vulns(found))

    def test_include_word_inside_a_string_is_not_file_inclusion(self):
        # The word "include" in a log message must not be read as an include sink.
        found = _scan({"log.php": (
            "<?php\n"
            "$x = $_GET['v'];\n"
            "Yii::log(\"request does not include any changes \" . $x);\n")})
        self.assertNotIn("file_inclusion", _vulns(found))

    def test_yii_parameterized_activerecord_is_clean(self):
        # A bound condition (static string + params array) is not SQL injection.
        found = _scan({"model.php": (
            "<?php\nCar::model()->findAll(\"n=:n\", array(':n' => $_GET['n']));\n")})
        self.assertNotIn("sqli", _vulns(found))

    def test_in_memory_collection_find_is_clean(self):
        # collect($rows)->find($id) is an in-memory lookup, not a DB query.
        found = _scan({"c.php": (
            "<?php\n$id = $_GET['id'];\n$row = collect($rows)->find($id);\n")})
        self.assertNotIn("sqli", _vulns(found))

    def test_non_model_repository_find_is_clean(self):
        # ->find()/->exists() on a non-model receiver is not an ActiveRecord query.
        found = _scan({"r.php": (
            "<?php\n$x = $repo->find($_GET['id']);\n"
            "$y = $disk->exists(\"a/\" . $_GET['f']);\n")})
        self.assertNotIn("sqli", _vulns(found))

    def test_upload_tmp_name_read_is_clean(self):
        # fopen($_FILES[..]['tmp_name']) is every CSV/upload import, not a traversal.
        found = _scan({"imp.php": (
            "<?php\n$h = fopen($_FILES['csv']['tmp_name'], 'r');\n")})
        self.assertNotIn("path_traversal", _vulns(found))

    def test_onsite_redirect_is_clean(self):
        # a fixed on-site prefix leaves the host/path root fixed -> not an open redirect.
        found = _scan({"go.php": (
            "<?php\nheader('Location: view.php?id=' . $_GET['id']);\n")})
        self.assertNotIn("open_redirect", _vulns(found))


if __name__ == "__main__":
    unittest.main(verbosity=2)
