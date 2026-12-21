defmodule PinStripe.WebhookController do
  @moduledoc """
  Base controller for handling Stripe webhook events.

  This module provides a `use` macro that injects webhook handling functionality
  into your Phoenix controller. It automatically verifies webhook signatures and
  dispatches events to handler functions defined using the `handle/2` macro.

  ## Usage

  Create a controller in your Phoenix app and define event handlers:

      defmodule MyAppWeb.StripeWebhookController do
        use PinStripe.WebhookController

        handle "customer.created", fn event ->
          # Process customer.created event
          customer = event["data"]["object"]
          IO.inspect(customer, label: "New customer")
          :ok
        end

        handle "invoice.paid", MyApp.InvoicePaidHandler
      end

  Then add it to your router:

      scope "/webhooks" do
        pipe_through [:api]

        post "/stripe", StripeWebhookController, :create
      end

  ## Configuration

  Configure your webhook secret:

      config :pin_stripe,
        stripe_webhook_secret: "whsec_..."

  ### Multiple Webhook Endpoints

  If your application handles multiple Stripe webhook endpoints with different
  signing secrets (for example, a standard account endpoint and a Stripe Connect
  endpoint), pass `:secret_key` or `:secret` when using `PinStripe.WebhookController`:

      # Reads Application.fetch_env!(:pin_stripe, :stripe_connect_webhook_secret)
      defmodule MyAppWeb.StripeConnectWebhookController do
        use PinStripe.WebhookController, secret_key: :stripe_connect_webhook_secret
      end

      # Or resolve dynamically via an MFA tuple
      defmodule MyAppWeb.DynamicWebhookController do
        use PinStripe.WebhookController, secret: {MyApp.StripeConfig, :webhook_secret, []}
      end

  ## Security

  This controller automatically verifies webhook signatures using the
  `stripe-signature` header. Invalid signatures are rejected with a 400 response.

  The raw request body must be available in `conn.assigns.raw_body` for signature
  verification to work. Use PinStripe.ParsersWithRawBody in your endpoint.

  ## Handler Functions

  Handlers can be either:
  - Anonymous functions that take the event as an argument
  - Module names that implement a `handle_event/1` function

  ### Function Handler Example

      handle "customer.created", fn event ->
        # Process customer.created event
        :ok
      end

  ### Module Handler Example

      handle "invoice.paid", MyApp.InvoicePaidHandler

  Then create the handler module:

      defmodule MyApp.InvoicePaidHandler do
        def handle_event(event) do
          invoice = event["data"]["object"]
          # Process the paid invoice
          :ok
        end
      end

  ## Error Handling

  The controller returns HTTP 200 for any handler that completes normally (regardless
  of return value). Stripe considers a 200 response as successful delivery and will not
  retry the event.

  If a handler raises an exception, it propagates through Phoenix, which returns a 500
  response. Stripe treats any non-2xx response as a failure and retries with exponential
  backoff (5 min, 30 min, 2 hours, 5 hours, 10 hours, then every 12 hours).

  **Warning:** After 3 days of consecutive failures, Stripe disables the endpoint
  entirely. Once disabled, *all* events stop being delivered — not just the ones that
  failed. Use `raise` only for transient failures (e.g., database timeouts) where a
  retry is likely to succeed.

  ### Examples

      # Successful handling — returns 200
      handle "invoice.paid", fn event ->
        MyApp.Billing.process_invoice(event["data"]["object"])
        :ok
      end

      # Permanent failure — returns 200, handle the error yourself
      handle "checkout.session.completed", fn event ->
        case MyApp.Billing.provision(event) do
          :ok -> :ok
          {:error, reason} -> MyApp.ErrorReporter.report(reason, event)
        end
      end

      # Transient failure — raises, returns 500, Stripe retries
      handle "customer.subscription.updated", fn event ->
        MyApp.Billing.sync_subscription!(event["data"]["object"])
      end
  """

  @default_secret_sentinel :__pin_stripe_default_secret__

  defmacro __using__(opts) do
    secret_opt = Keyword.get(opts, :secret, @default_secret_sentinel)
    secret_key = Keyword.get(opts, :secret_key, :stripe_webhook_secret)

    quote do
      use PinStripe.WebhookHandler
      use Phoenix.Controller, formats: [:json]
      import Plug.Conn
      require Logger

      @pin_stripe_secret_opt unquote(secret_opt)
      @pin_stripe_secret_key unquote(secret_key)

      @doc """
      Handles incoming Stripe webhook events.

      Verifies the `stripe-signature` header and dispatches events with a `"type"`
      field to the matching `handle/2` clause.
      """
      def create(conn, params) do
        conn = verify_signature(conn)

        if conn.halted do
          conn
        else
          dispatch_event(conn, params)
        end
      end

      defp dispatch_event(conn, %{"type" => type} = params) do
        Logger.info("[#{inspect(__MODULE__)}] Received webhook: #{type}")

        # Forward to this module's handle_event function (generated via `use PinStripe.WebhookHandler` above)
        __MODULE__.handle_event(type, params)

        send_resp(conn, 200, "")
      end

      defp dispatch_event(conn, _params) do
        Logger.warning("[#{inspect(__MODULE__)}] Received webhook without type field")
        send_resp(conn, 400, "missing event type")
      end

      defp verify_signature(conn) do
        secret =
          PinStripe.WebhookController.resolve_secret!(
            @pin_stripe_secret_opt,
            @pin_stripe_secret_key
          )

        with {:ok, signature} <- get_signature(conn),
             {:ok, raw_body} <- reconstruct_raw_body(conn),
             :ok <- PinStripe.WebhookSignature.verify(raw_body, signature, secret) do
          conn
        else
          {:error, error} ->
            Logger.error("[#{inspect(__MODULE__)}] Invalid signature: #{error}")

            conn
            |> send_resp(400, "invalid signature")
            |> halt()
        end
      end

      defp get_signature(conn) do
        case get_req_header(conn, "stripe-signature") do
          [signature] -> {:ok, signature}
          _ -> {:error, "no signature"}
        end
      end

      defp reconstruct_raw_body(%{assigns: %{raw_body: chunks}}) when is_list(chunks) do
        # Chunks are prepended, so reverse before concatenating
        raw_body =
          chunks
          |> Enum.reverse()
          |> IO.iodata_to_binary()

        {:ok, raw_body}
      end

      defp reconstruct_raw_body(_conn) do
        {:error,
         "missing raw_body in conn.assigns; ensure PinStripe.ParsersWithRawBody is configured for this webhook path"}
      end
    end
  end

  @doc false
  def resolve_secret!(@default_secret_sentinel, secret_key) when is_atom(secret_key) do
    :pin_stripe
    |> Application.fetch_env!(secret_key)
    |> validate_secret!(secret_key)
  end

  def resolve_secret!({module, fun, args}, _secret_key)
      when is_atom(module) and is_atom(fun) and is_list(args) do
    apply(module, fun, args)
    |> validate_secret!(:secret)
  end

  def resolve_secret!(secret, _secret_key) when is_binary(secret) do
    validate_secret!(secret, :secret)
  end

  def resolve_secret!(nil, _secret_key) do
    validate_secret!(nil, :secret)
  end

  def resolve_secret!(_invalid, _secret_key) do
    raise ArgumentError,
          "Invalid :secret option for PinStripe.WebhookController; expected a {module, fun, args} tuple or a \"whsec_...\" string."
  end

  defp validate_secret!("whsec_" <> rest = secret, _source) when byte_size(rest) > 0, do: secret

  defp validate_secret!(nil, source) do
    raise ArgumentError,
          "Stripe webhook secret (#{inspect(source)}) is nil. Configure a signing secret starting with \"whsec_\"."
  end

  defp validate_secret!(_invalid, source) do
    raise ArgumentError,
          "Invalid Stripe webhook secret (#{inspect(source)}): expected a binary starting with \"whsec_\" followed by a non-empty secret."
  end
end
