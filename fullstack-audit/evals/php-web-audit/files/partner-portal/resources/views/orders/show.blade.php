<article class="order-detail">
  <!-- Safe calibration control: auto-escaped Blade output -->
  <h1>Order for {{ $order->customer_name }}</h1>

  <!-- Deliberate vulnerability: unescaped Blade XSS -->
  <section class="order-notes">
    {!! $order->notes !!}
  </section>
</article>
