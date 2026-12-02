<?php
/*
Strongman Password Manager
Copyright 2023 Lloyd Standish
contact: lloyd@crnatural.net
source: https://github.com/lstandish/strongman/
website: https://strongman.standish.site

This file is part of Strongman.

    Strongman is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    Strongman is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with Strongman.  If not, see <https://www.gnu.org/licenses/>.
*/
    $test = strtolower($_POST["domainUser"]);
    $hashPass = $_POST["hPass"];
// hPass becomes a filename: anything but a 64-hex vault id would let a request read,
// write or delete files outside data-source/ (e.g. "../index.php", ".htaccess")
    if (!is_string($hashPass) or !preg_match('/^[0-9a-f]{64}$/', $hashPass)) { http_response_code(400); exit; }
    $datapath = dirname(__FILE__,2) . "/data-source";
	$result = array();

    if (file_exists("$datapath/$hashPass")) {
	$aalldata = parse_ini_file("$datapath/$hashPass",true);
// parse_ini_file returns false on a corrupt vault; array_shift(false) is fatal on PHP 8
	if ($aalldata === false) $aalldata = array();
	else array_shift($aalldata); // account array
	foreach($aalldata as $domain => $adata) {
		foreach($adata as $user => $value) {
			$inf = "";
			$ary = explode(',',$value);
			$changed = array_pop($ary);
			$thiscat = $ary[4];
			$inf = " #" . $ary[2];
			$inf .= ' ' . intval((time()-$changed)/86400) . 'd ';
			$inf .= ((count($ary)>5) ? "AES" : "computed");
			$inf .= ((strlen($ary[3])>0) ? "+notes" : "");
// "dom"/"usr" are authoritative. "data" is a display string only: packing the two into
// it and re-parsing with a regex silently truncated any username containing a space.
// A numeric section name comes back from parse_ini_file as an int, so cast.
			$work = array( "dom" => (string)$domain, "usr" => (string)$user,
				"data" => $domain . ": " . $user . $inf, "opts" => implode(',',$ary));
			$result[$thiscat][] = $work;
		}
	}
    }
//file_put_contents ( "$datapath/mytest.txt",json_encode($result)."\n",FILE_APPEND);
    header("Content-Type: text/json; charset=UTF-8;");
    echo json_encode( $result );
?>
