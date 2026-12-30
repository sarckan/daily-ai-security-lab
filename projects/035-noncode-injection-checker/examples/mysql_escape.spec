# Backslash dialect (MySQL default): quote doubling alone is not enough
template: SELECT id FROM notes WHERE title = '{title}' AND owner = '{owner}'
dialect: backslash
title = quote_escape
owner = backslash_escape
