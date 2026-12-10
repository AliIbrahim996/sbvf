<?php
// Intentionally insecure (academic SAST target, improvement 4.6): SSTI.

function preview_twig($twig)
{
    $tpl = $_POST['tpl'];
    $page = $twig->createTemplate($tpl);                 // VULN: SSTI
    return $page;
}

function preview_blade()
{
    return Blade::render($_POST['body'], []);            // VULN: SSTI
}

function preview_smarty($smarty)
{
    $smarty->assign('ok', true);
    $smarty->display('string:' . $_GET['t']);            // VULN: SSTI
}
