<?php
// Safe twins of app.php: user input is template data, never template source.

function page_twig($twig)
{
    return $twig->load('page.twig');
}

function page_smarty($smarty)
{
    $smarty->assign('name', 'world');
    $smarty->display('index.tpl');
}
