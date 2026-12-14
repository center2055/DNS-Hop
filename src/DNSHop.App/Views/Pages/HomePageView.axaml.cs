using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using DNSHop.App.Localization;

namespace DNSHop.App.Views.Pages;

public partial class HomePageView : UserControl
{
    public HomePageView()
    {
        InitializeComponent();
    }

    // FluentAvalonia fills this tooltip from its own strings, which follow the system locale. The
    // language can only change on Settings and this view is rebuilt on return, so once is enough.
    private void OnUpdateBannerTemplateApplied(object? sender, TemplateAppliedEventArgs e)
    {
        if (e.NameScope.Find<Button>("CloseButton") is { } closeButton)
        {
            ToolTip.SetTip(closeButton, LocalizationService.Instance["Common.Close"]);
        }
    }
}
