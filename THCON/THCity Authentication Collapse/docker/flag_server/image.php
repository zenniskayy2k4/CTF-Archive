<?php

$img = "./images/" . $_GET["img"] ?? "";
if(is_file($img)){
  $mime = mime_content_type($img);
  if($mime){
    header("Content-Type: $mime");
  }
  readfile($img);
}
