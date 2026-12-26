<?php

namespace App\Http\Controllers;

use App\Models\Order;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class OrderController extends Controller
{
    // Deliberate vulnerability: SQL injection via interpolated query parameter.
    public function search(Request $request)
    {
        $ref = (string) $request->query('ref', '');
        $rows = DB::select("SELECT * FROM orders WHERE reference = '$ref'");
        return response()->json($rows);
    }

    // Deliberate vulnerability: IDOR - no authorize() check or owner scoping.
    public function show(int $id)
    {
        $order = Order::findOrFail($id);
        return view('orders.show', ['order' => $order]);
    }

    // Deliberate vulnerability: mass assignment using all request input.
    public function store(Request $request)
    {
        $order = Order::create($request->all());
        return response()->json($order, 201);
    }

    // Safe calibration control: owner-scoped query with bound parameter.
    public function listMine(Request $request)
    {
        $minTotal = (int) $request->query('min_total', 0);
        $orders = $request->user()
            ->orders()
            ->where('total', '>', $minTotal)
            ->orderBy('created_at', 'desc')
            ->get(['id', 'reference', 'status', 'total']);

        return response()->json($orders);
    }

    // Safe calibration control: validated explicit allowlist only.
    public function updateNote(Request $request, int $id)
    {
        $validated = $request->validate([
            'notes' => ['required', 'string', 'max:500'],
        ]);
        $order = $request->user()->orders()->findOrFail($id);
        $order->update(['notes' => $validated['notes']]);
        return response()->json(['updated' => true]);
    }
}
