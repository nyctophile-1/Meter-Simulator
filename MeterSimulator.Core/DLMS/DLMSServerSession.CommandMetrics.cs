using Gurux.DLMS;
using Gurux.DLMS.Enums;

namespace MeterSimulator.DLMS;

public partial class DLMSServerSession
{
    private long _successfulCommands;
    private bool _associationAction;
    private bool _invocationCounterRead;
    private bool _pendingBlockSuccess;
    private bool _pendingOperation;
    private bool _commandSucceeded;
    private byte[]? _pendingReleaseResponse;

    public long SuccessfulCommands => Interlocked.Read(ref _successfulCommands);

    public override void HandleRequest(GXServerReply reply)
    {
        _associationAction = false;
        _invocationCounterRead = false;
        _pendingReleaseResponse = null;
        base.HandleRequest(reply);

        if (reply.Command == Command.Aarq)
        {
            ResetCommandSession();
        }
        else if (reply.Command == Command.ReleaseRequest)
        {
            // The brain uses WRAPPER framing; a service error is not a release response.
            bool complete = _commandSucceeded && !_pendingOperation &&
                reply.Reply is { Length: > 8 } && reply.Reply[8] == (byte)Command.ReleaseResponse;
            ResetCommandSession();
            if (complete) _pendingReleaseResponse = reply.Reply;
        }
    }

    public bool RecordResponseSent(byte[] response)
    {
        if (_pendingReleaseResponse is null || !ReferenceEquals(response, _pendingReleaseResponse))
            return false;

        _pendingReleaseResponse = null;
        Interlocked.Increment(ref _successfulCommands);
        return true;
    }

    public void ResetCommandSession()
    {
        _commandSucceeded = false;
        _pendingOperation = false;
        _pendingBlockSuccess = false;
        _pendingReleaseResponse = null;
    }

    private void ObserveCommandResponse(byte[]? pdu, bool finalBlock)
    {
        if (pdu is not null)
        {
            if (pdu.Length == 0 || _invocationCounterRead ||
                (Command)pdu[0] is not (Command.GetResponse or Command.SetResponse or Command.MethodResponse) ||
                ((Command)pdu[0] == Command.MethodResponse && _associationAction))
                return;

            _commandSucceeded = false;
            _pendingOperation = true;
            try
            {
                _pendingBlockSuccess = IsSuccessfulResponse(pdu);
            }
            catch (Exception)
            {
                // A partial or unsupported list must not interrupt the meter response.
                _pendingBlockSuccess = false;
            }
        }

        if (finalBlock && _pendingOperation)
        {
            _commandSucceeded = _pendingBlockSuccess;
            _pendingOperation = false;
            _pendingBlockSuccess = false;
        }
    }

    private bool IsSuccessfulResponse(byte[] pdu)
    {
        if (pdu.Length < 4)
        {
            return false;
        }

        return (Command)pdu[0] switch
        {
            Command.GetResponse => pdu[1] switch
            {
                1 => pdu[3] == 0,
                2 => pdu.Length >= 10 && pdu[3] == 1 && pdu[8] == 0,
                3 => SuccessfulList(pdu, containsValues: true),
                _ => false,
            },
            Command.SetResponse => pdu[1] switch
            {
                1 => pdu[3] == 0,
                3 => pdu.Length >= 8 && pdu[3] == 0,
                5 => SuccessfulList(pdu, containsValues: false),
                _ => false,
            },
            Command.MethodResponse when !_associationAction => pdu[1] switch
            {
                1 => pdu.Length >= 5 && pdu[3] == 0 &&
                    (pdu[4] == 0 || (pdu.Length >= 6 && pdu[4] == 1 && pdu[5] == 0)),
                2 => pdu.Length >= 9 && pdu[3] == 1,
                _ => false,
            },
            _ => false,
        };
    }

    private static bool SuccessfulList(byte[] pdu, bool containsValues)
    {
        var data = new GXByteBuffer(pdu) { Position = 3 };
        int count = data.GetUInt8();

        if ((count & 0x80) != 0)
        {
            int length = count & 0x7f;
            count = 0;

            if (length is < 1 or > 4 || data.Available < length)
            {
                return false;
            }

            for (int i = 0; i < length; i++)
            {
                count = (count << 8) | data.GetUInt8();
            }
        }

        if (count <= 0 || count > data.Available)
        {
            return false;
        }

        for (int i = 0; i < count; i++)
        {
            if (data.Available == 0 || data.GetUInt8() != 0)
            {
                return false;
            }

            if (containsValues)
            {
                GXDLMSClient.GetValue(data);
            }
        }

        return data.Available == 0;
    }
}
