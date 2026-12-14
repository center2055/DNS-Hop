using Avalonia;
using Avalonia.Data;
using Avalonia.Data.Converters;
using Avalonia.Markup.Xaml;
using System;
using System.Collections.Generic;
using System.Globalization;

namespace DNSHop.App.Localization;

/// <summary>
/// Shows a raw value, such as an enum member or a saved setting, through the key "Prefix.Value".
/// The value itself stays untranslated, so bindings and logic can keep using it. Values without
/// a key are shown as they are, which covers addresses and other literal data.
/// </summary>
public sealed class LocalizeValueExtension : MarkupExtension
{
    public string Prefix { get; set; } = string.Empty;

    public string Path { get; set; } = ".";

    public override object ProvideValue(IServiceProvider serviceProvider)
    {
        return new MultiBinding
        {
            Bindings =
            {
                new Binding(Path),
                new Binding(nameof(LocalizationService.CurrentCulture)) { Source = LocalizationService.Instance },
            },
            Converter = new ValueConverter(Prefix),
        };
    }

    private sealed class ValueConverter(string prefix) : IMultiValueConverter
    {
        public object? Convert(IList<object?> values, Type targetType, object? parameter, CultureInfo culture)
        {
            if (values[0] is null || values[0] == AvaloniaProperty.UnsetValue)
            {
                return string.Empty;
            }

            var value = values[0]!.ToString() ?? string.Empty;
            var key = $"{prefix}.{value}";
            var text = LocalizationService.Instance[key];
            return string.Equals(text, key, StringComparison.Ordinal) ? value : text;
        }
    }
}
