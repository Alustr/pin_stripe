defmodule PinStripe.WebhookSignature do
  @moduledoc """
  Verifies Stripe webhook signatures.

  Stripe signs webhook events and includes the signature in the `stripe-signature`
  header. This module verifies that signature to ensure the webhook came from Stripe.

  See: https://docs.stripe.com/webhooks#verify-official-libraries

  ## Configuration

  Configure your webhook secret in your application config:

      config :pin_stripe,
        stripe_webhook_secret: "whsec_..."

  ## Usage

      payload = ~s({"id": "evt_test", "type": "customer.created"})
      signature = get_req_header(conn, "stripe-signature")
      secret = Application.fetch_env!(:pin_stripe, :stripe_webhook_secret)

      case WebhookSignature.verify(payload, signature, secret) do
        :ok ->
          # Process webhook
        {:error, reason} ->
          # Reject webhook
      end
  """

  @schema "v1"
  @valid_period_in_seconds 300

  @doc """
  Signs payload with timestamp and secret.

  Useful for testing webhook handling.

  ## Examples

      iex> payload = ~s({"type": "test"})
      iex> timestamp = System.system_time(:second)
      iex> secret = "whsec_test"
      iex> signature = PinStripe.WebhookSignature.sign(payload, timestamp, secret)
      iex> String.starts_with?(signature, "t=")
      true
  """
  @spec sign(binary(), integer(), binary()) :: binary()
  def sign(payload, timestamp, secret) do
    signature = "#{@schema}=" <> hash(timestamp, payload, secret)
    "t=#{timestamp}," <> signature
  end

  @doc """
  Verifies payload against signature and secret.

  Returns `:ok` if the signature is valid and not expired.
  Returns `{:error, reason}` otherwise.

  Supports headers with multiple `v1` signatures (sent by Stripe during webhook
  signing secret rotation) and succeeds if any `v1` signature matches.

  ## Options

    * `:tolerance` - Maximum age of the signature in seconds to prevent replay
      attacks (default: `300`, i.e. 5 minutes).

  ## Examples

      iex> payload = ~s({"type": "test"})
      iex> timestamp = System.system_time(:second)
      iex> secret = "whsec_test"
      iex> signature = PinStripe.WebhookSignature.sign(payload, timestamp, secret)
      iex> PinStripe.WebhookSignature.verify(payload, signature, secret)
      :ok
  """
  @spec verify(binary(), binary(), binary(), keyword()) :: :ok | {:error, binary()}
  def verify(payload, signature, secret, opts \\ []) do
    tolerance = Keyword.get(opts, :tolerance, @valid_period_in_seconds)

    with {:ok, timestamp, hashes} <- parse(signature, @schema) do
      current_timestamp = System.system_time(:second)
      expected = hash(timestamp, payload, secret)

      cond do
        timestamp + tolerance < current_timestamp ->
          {:error, "signature is expired"}

        not Enum.any?(hashes, &Plug.Crypto.secure_compare(&1, expected)) ->
          {:error, "signature is incorrect"}

        true ->
          :ok
      end
    end
  end

  defp parse(signature, schema) do
    {timestamp, hashes} =
      signature
      |> String.split(",")
      |> Enum.reduce({nil, []}, fn pair, {ts, acc} ->
        case String.split(pair, "=", parts: 2) do
          ["t", value] -> {value, acc}
          [^schema, value] when value != "" -> {ts, [value | acc]}
          _ -> {ts, acc}
        end
      end)

    with timestamp when is_binary(timestamp) <- timestamp,
         {parsed_ts, ""} <- Integer.parse(timestamp),
         [_ | _] = hashes <- Enum.reverse(hashes) do
      {:ok, parsed_ts, hashes}
    else
      _ -> {:error, "signature is in a wrong format or is missing #{schema} schema"}
    end
  end

  defp hash(timestamp, payload, secret) do
    :crypto.mac(:hmac, :sha256, secret, ["#{timestamp}.", payload])
    |> Base.encode16(case: :lower)
  end
end
