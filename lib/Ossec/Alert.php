<?php
/* @(#) $Id: Alert.php,v 1.4 2008/03/03 15:12:18 dcid Exp $ */

/**
 * Ossec Framework
 * 
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 * @category   Ossec
 * @package    Ossec
 * @version    $Id: Alert.php,v 1.4 2008/03/03 15:12:18 dcid Exp $
 * @author     Chris Abernethy
 * @copyright  Copyright (c) 2007-2008, Daniel B. Cid <dcid@ossec.net>, All rights reserved.
 * @license    http://www.gnu.org/licenses/gpl-3.0.txt GNU Public License
 */

/**
 * 
 * 
 * @category   Ossec
 * @package    Ossec
 * @copyright  Copyright (c) 2007-2008, Daniel B. Cid, All rights reserved.
 */
class Ossec_Alert {

    var $time;
    var $id;
    var $level;
    var $user;
    var $srcip;
    var $description;
    var $location;
    var $msg;

    function toHtml( ) {

        $date    = date('Y M d H:i:s', (int)$this->time);
        $id = os_html($this->id);
        $level = os_html($this->level);
        $description = os_html($this->description);
        $location = os_html($this->location);
        $id_link = '<a href="https://www.ossec.net/doc/search.html?q=rule-id-' . rawurlencode((string)$this->id) . '">' . $id . '</a>';
        $message = join( '<br/>', array_map('os_html', $this->msg) );

        $srcip = "";
        if( $this->srcip != '(none)' && $this->srcip != "") {
            $srcip = '<div class="alertindent">Src IP: </div>'.os_html($this->srcip).'<br/>';
        }

        $user = "";
        if( $this->user != '') {
            $user = '<div class="alertindent">User: </div>'.os_html($this->user).'<br/>';
        }

        $class = 'level_'.os_alert_key($this->level).' id_'.os_alert_key($this->id).' srcip_'.os_alert_key($this->srcip);

        return <<<HTML
        <div class="alert $class">
            <span class="alertdate">$date</span>
            <div class="alertindent">Level: </div><div class="alertlevel">$level - <span class="alertdescription">$description</span></div>
            <div class="alertindent">Rule Id: </div>$id_link <br />
            <div class="alertindent">Location: </div>$location<br />
            $srcip
            $user
            <div class="msg">$message</div>
        </div>
HTML;
    }
};

?>
