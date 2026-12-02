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
function remove_notes ($opts) {
	$awork = explode(",",$opts);
	array_splice($awork,3,1);
	return implode(",",$awork);
}
// Strip BOTH ciphertext fields (5 = password, 3 = notes). Since v2 every record is
// sealed with a fresh random nonce, so the ciphertext differs on every save even when
// the plaintext is identical. Comparing the raw blob would flag every save as changed.
// Splice index 5 before index 3 or the second splice hits the wrong field.
function remove_ct ($opts) {
	$awork = explode(",",$opts);
	if (count($awork) > 5) array_splice($awork,5,1);
	array_splice($awork,3,1);
	return implode(",",$awork);
}
    $hashPass = json_decode(stripslashes($_POST["hPass"]));
// hPass becomes a filename: anything but a 64-hex vault id would let a request read,
// write or delete files outside data-source/ (e.g. "../index.php", ".htaccess")
    if (!is_string($hashPass) or !preg_match('/^[0-9a-f]{64}$/', $hashPass)) { http_response_code(400); exit; }
    $check = json_decode(stripslashes($_POST["check"]));
    $entries = json_decode(stripslashes($_POST["entries"]),true);

    $multiple = (count($entries)>1);
    $beta_mode = true;
    $retval = 0;
    $start_date= 0;
    $aes_expire = 0;
    $trial_secs = 60*60*24*21;
    $curtime = time();

/*
var venc = (retval & (1 << 0)); // venc
var aes = (retval & (1 << 1)); // aes
var paid = (retval & (1 << 2));
var exists = (retval & (1 << 3)); // check only: domain  + username has stored password
*/

    $datapath = dirname(__FILE__,2) . "/data-source";
    if (file_exists("$datapath/$hashPass")) {
	$config_data = parse_ini_file("$datapath/$hashPass",true);
	$account = array_shift($config_data);
	list( $start_date,$aes_expire) = explode(',',$account['dates']);
    } else {
	$start_date = $curtime;
	$aes_expire = -1; // $start_date + $trial_secs; // -1 is for permanent free account
	$account = array(
		'dates' => "$start_date,$aes_expire", // 21 days free aes password storage.
		'custcats' => "Uncategorized,Banking,E-commerce,Services,Social Media,Tools/Admin,Forums,Government,Unused,Unused"
	);
	$config_data = array();
	if (!$check) {
		include "new_account.php";
	}
    }
	$aes_expire = -1; // permanent free account
	if ($aes_expire > -1 and time() > $aes_expire) $retval += 1;  // account expired
	if ($aes_expire - $start_date > $trial_secs) $retval += 4; // paid account
//	if (substr_count($options,",") > 3) {
// aes password to be stored
//		$retval += 2;
//	}

// when checking bits, enclose in parens before negating
	if (!($retval & 1)) {
		foreach ($entries as $entry) {
// Spaces INSIDE a domain are fine and are deliberately preserved. Leading/trailing ones
// are not: ini section names are not trimmed by the parser but ini keys are, so an
// untrimmed section becomes a ghost that can be read and deleted but never updated.
// ; ] [ ' and newlines make parse_ini_file return false for the entire vault.
			$domain = preg_replace('/[?{}|&~!()^";\[\]\'\r\n]/',"",$entry["domain"]);
			$domain = trim($domain);
			if (strlen($domain) > 100) continue;
			$user = trim(preg_replace('/[?{}|&~!()^";\[\]\'\r\n]/',"",$entry["user"]));
// a bare true/false/on/off/yes/no/null/none as an ini KEY is a syntax error that makes
// the whole vault unreadable
			if (preg_match('/^(true|false|on|off|yes|no|null|none)$/i',$user)) continue;
			if (strlen($user) > 70 ) continue;
			$options = $entry["opts"];
			$awork = explode(",",$options);
// fields 0-2 must be plain digits: PHP 8 compares "10<?php..." to 16 as strings and passes it
			$cont = (sizeof($awork) >= 5 and sizeof($awork) < 7
				and preg_match('/^[0-9]+$/', $awork[0]) and preg_match('/^[0-9]+$/', $awork[1])
				and preg_match('/^[0-9]+$/', $awork[2]));
			if ($cont) {
				$cont = ($awork[0] > 0 and $awork[0] < 16);
				if ($cont) $cont = ($awork[1] > 3 and $awork[1] < 35);
				if ($cont) $cont = ($awork[2] > -1 and $awork[2] < 100);
				if ($cont) $cont = (preg_match('/[?{}|&~!()^"]/',$awork[3]) === 0 and strlen($awork[3])<2000);
				if ($cont and sizeof($awork)>5) $cont = (preg_match('/[?{}|&~!()^"]/',$awork[5]) === 0 and strlen($awork[5])<1000);
// category is written verbatim into the vault, so it must be the 0-9 index the page sends
				if ($cont) $cont = (isset($awork[4]) and preg_match('/^[0-9]$/', $awork[4]));
			}
			if (!$cont) continue;
			$warn = false;
			$changed = true;
			if (isset($config_data[$domain][$user])) {
				$work = $config_data[$domain][$user];
				$notime = substr($work,0,strrpos($work,','));
// $changed gates the WRITE, so it must consider everything: a password-only edit changes
// nothing but the ciphertext, and skipping that would silently discard the user's save.
				$changed = ($notime != $options);
// $warn gates the "already exists, overwrite?" prompt. Ciphertext is opaque here and is
// re-randomised on every save, so comparing it would prompt every time. The client
// compares the decrypted plaintext and prompts on top of this.
				$warn = (remove_ct($notime) != remove_ct($options));
			}
			if ($check) {
				if ($warn) $retval += 8;
				header("Content-Type: text/json; charset=UTF-8;");
				echo json_encode( array($retval,$start_date) );
				return;
			} elseif ($changed) {
// $stamp is per-entry: $curtime used to be clobbered here and leaked into later entries
				$stamp = $curtime;
				if (isset($config_data[$domain][$user])) {
					$work = $config_data[$domain][$user];
					$lastcomma = strrpos($work,',');
					$notime = substr($work,0,$lastcomma);
// +1 or the leading comma is kept and line below adds a second, yielding ",,<time>"
					if ($multiple or remove_notes($notime) == remove_notes($options)) $stamp = substr($work,$lastcomma+1);
				}
				$config_data[$domain][$user]=$options . ",$stamp" ;
			}
		}
		ksort($config_data);
		$config_data = array('_my_account_' => $account) + $config_data;
		$new_content = '';
		foreach ($config_data as $section => $section_content) {
			if ($section) {
				$new_content .= "[$section]\n";
				foreach ($section_content as $key => $value) {
					$new_content .= "$key = $value\n";
				}
			}
		}
		file_put_contents("$datapath/$hashPass", $new_content);
//	file_put_contents ( "/var/www/lloyd/passwords/data-source/mytest.txt",print_r($new_content,true) . "\n"); //,FILE_APPEND);
	}
    header("Content-Type: text/json; charset=UTF-8;");
    echo json_encode( array($retval,$start_date) );
?>
