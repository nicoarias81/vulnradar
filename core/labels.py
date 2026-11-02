"""Public wording; persisted category/rule identifiers remain API-compatible."""
CATEGORY_DISPLAY={
    'Earned the hype':'High attention + observed exploitation',
    'Overhyped':'Attention with limited exploitation evidence',
    'Sleeper':'Observed exploitation + lower recent attention',
    'Watch':'PoC or prediction: attacks unconfirmed',
    'Quiet':'Limited attention; review evidence',
    'Unknown':'Insufficient data',
}


def category_display(key):
    return CATEGORY_DISPLAY.get(key,key or 'Uncategorized')
