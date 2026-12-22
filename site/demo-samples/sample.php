<?php
// A tiny product lookup endpoint
$conn = new mysqli("localhost", "web", "web", "shop");

$id = $_GET["id"];
// request parameter concatenated into the query
$res = $conn->query("SELECT name, price FROM products WHERE id = " . $id);

$row = $res->fetch_assoc();
echo "<div class='name'>" . $row["name"] . "</div>";
