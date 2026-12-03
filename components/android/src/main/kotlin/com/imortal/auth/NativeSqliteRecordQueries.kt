package com.imortal.auth

/** Fixed internal SQL. Bounds apply before CursorWindow/getBlob materialization.
 * Invalid present values become non-null empty sentinels so they cannot be
 * mistaken for legitimately absent optional activation evidence. */
internal object NativeSqliteRecordQueries {
    const val metadata = """SELECT
    CASE WHEN typeof(profile)='text' AND length(CAST(profile AS BLOB)) = 64 THEN profile ELSE '' END AS profile,
    CASE WHEN typeof(generation)='integer' AND generation BETWEEN 1 AND 9223372036854775806 THEN generation ELSE 0 END AS generation
FROM metadata WHERE id=1 LIMIT 2"""
    const val credential = """SELECT
    CASE WHEN typeof(stage)='text' AND length(CAST(stage AS BLOB)) <= 20 THEN stage ELSE '' END AS stage,
    CASE WHEN typeof(request)='text' AND length(CAST(request AS BLOB)) = 64 THEN request ELSE '' END AS request,
    CASE WHEN typeof(envelope)='text' AND length(CAST(envelope AS BLOB)) = 64 THEN envelope ELSE '' END AS envelope,
    CASE WHEN typeof(ciphertext)='blob' AND length(ciphertext) BETWEEN 37 AND 16420 THEN ciphertext ELSE X'' END AS ciphertext,
    CASE WHEN typeof(ciphertext_digest)='text' AND length(CAST(ciphertext_digest AS BLOB)) = 64 THEN ciphertext_digest ELSE '' END AS ciphertext_digest,
    CASE WHEN activation IS NULL THEN NULL WHEN typeof(activation)='blob' AND length(activation) BETWEEN 1 AND 4096 THEN activation ELSE X'' END AS activation,
    CASE WHEN activation_signature IS NULL THEN NULL WHEN typeof(activation_signature)='blob' AND length(activation_signature) BETWEEN 64 AND 64 THEN activation_signature ELSE X'' END AS activation_signature,
    CASE WHEN activation_digest IS NULL THEN NULL WHEN typeof(activation_digest)='text' AND length(CAST(activation_digest AS BLOB)) = 64 THEN activation_digest ELSE '' END AS activation_digest
FROM credential WHERE id=1 LIMIT 2"""
    const val replacement = """SELECT
    CASE WHEN typeof(stage)='text' AND length(CAST(stage AS BLOB)) <= 20 THEN stage ELSE '' END AS stage,
    CASE WHEN typeof(request)='text' AND length(CAST(request AS BLOB)) = 64 THEN request ELSE '' END AS request,
    CASE WHEN typeof(envelope)='text' AND length(CAST(envelope AS BLOB)) = 64 THEN envelope ELSE '' END AS envelope,
    CASE WHEN typeof(ciphertext_digest)='text' AND length(CAST(ciphertext_digest AS BLOB)) = 64 THEN ciphertext_digest ELSE '' END AS ciphertext_digest,
    CASE WHEN typeof(base_generation)='integer' AND base_generation BETWEEN 1 AND 9223372036854775806 THEN base_generation ELSE 0 END AS base_generation,
    CASE WHEN typeof(base_request)='text' AND length(CAST(base_request AS BLOB)) = 64 THEN base_request ELSE '' END AS base_request,
    CASE WHEN typeof(base_envelope)='text' AND length(CAST(base_envelope AS BLOB)) = 64 THEN base_envelope ELSE '' END AS base_envelope,
    CASE WHEN typeof(base_ciphertext_digest)='text' AND length(CAST(base_ciphertext_digest AS BLOB)) = 64 THEN base_ciphertext_digest ELSE '' END AS base_ciphertext_digest,
    CASE WHEN typeof(ciphertext)='blob' THEN length(ciphertext) ELSE 0 END AS ciphertext_length,
    CASE WHEN typeof(ciphertext)='blob' AND length(ciphertext) BETWEEN 37 AND 16420 THEN ciphertext ELSE X'' END AS ciphertext
FROM replacement WHERE id=1 LIMIT 2"""
    const val activation = """SELECT
    CASE WHEN activation IS NULL THEN NULL WHEN typeof(activation)='blob' AND length(activation) BETWEEN 1 AND 4096 THEN activation ELSE X'' END AS activation,
    CASE WHEN activation_signature IS NULL THEN NULL WHEN typeof(activation_signature)='blob' AND length(activation_signature) BETWEEN 64 AND 64 THEN activation_signature ELSE X'' END AS activation_signature,
    CASE WHEN activation_digest IS NULL THEN NULL WHEN typeof(activation_digest)='text' AND length(CAST(activation_digest AS BLOB)) = 64 THEN activation_digest ELSE '' END AS activation_digest
FROM credential WHERE id=1 LIMIT 2"""
}
