<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Order extends Model
{
    // Deliberate vulnerability: allows mass assignment of role, user_id, total, status.
    protected $guarded = [];
}
