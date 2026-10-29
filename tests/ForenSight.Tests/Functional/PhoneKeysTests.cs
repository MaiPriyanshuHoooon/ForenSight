using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Payee extraction on synthetic bank bodies: the anti-fraud footer is never the payee, a credit is never a payment.</summary>
public class PhoneKeysTests
{
    [Theory]
    [InlineData("Sent Rs.500.00 From HDFC Bank A/c *1234 To VPA 9811122233@ybl On 10/10/26 Ref 123. Not You? Call 18002586161/SMS BLOCK UPI to 7308080808", "9811122233")]
    [InlineData("Rs 500.00 debited from A/c XX1234 and paid to 9811122233 (UPI Ref 1). If not done by you, call 1800 2662 / SMS BLOCK 123 to 9215676766", "9811122233")]
    [InlineData("Rs 900.00 debited from A/c XX1234; paid to raj.k@okaxis (UPI Ref 2). SMS BLOCK UPI to 7308080808", "raj.k@okaxis")]
    [InlineData("Sent Rs.500.00 From HDFC Bank A/c *1234 To RAJ KUMAR On 10/10/26. Not You? SMS BLOCK UPI to 7308080808", null)]
    [InlineData("Rs 500 debited from A/c XX1234. Call 18002662 / SMS BLOCK 123 to 9215676766", null)]
    public void Payee_ignores_the_banks_anti_fraud_numbers(string body, string? want) => Assert.Equal(want, PhoneKeys.PayeeNumber(body));

    [Fact]
    public void Earliest_payee_by_position_wins_even_when_a_vpa_follows_a_number()
    {
        Assert.Equal("9811122233", PhoneKeys.PayeeNumber("Rs 50 debited from A/c XX1 paid to 9811122233 then to other@ybl"));
        Assert.Equal("other@ybl", PhoneKeys.PayeeNumber("Rs 50 debited from A/c XX1 paid to other@ybl then to 9811122233"));
    }

    [Fact]
    public void A_credit_without_a_debit_word_is_not_a_payment()
    {
        Assert.Null(PhoneKeys.PayeeNumber("Rs 500 credited to your A/c XX1234 by UPI payment from 9811122233@ybl"));
        Assert.Null(PhoneKeys.PayeeNumber("Payment received: Rs 500 to your account from 9811122233"));
        Assert.Equal("9811122233", PhoneKeys.PayeeNumber("Rs 500 debited from A/c XX1234 and credited to 9811122233@ybl"));
    }
}
