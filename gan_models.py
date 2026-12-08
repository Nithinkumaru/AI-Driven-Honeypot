"""The two Generative Adversarial Networks of the project (TensorFlow / Keras).

GAN 1 - behaviour (semi-supervised GAN)
    The discriminator has three outputs: legitimate, attacker, generated. The
    generator invents behaviour samples and the discriminator has to tell them apart
    from real ones while also separating legitimate visitors from attackers. On the
    live site only the discriminator is used.

GAN 2 - e-commerce data (conditional GAN)
    The generator turns random noise plus a product category into price, stock,
    rating, quantity and order hour. On the live site only the generator is used.
"""
import os

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")  # quieter TensorFlow
os.environ.setdefault("TF_ENABLE_ONEDNN_OPTS", "0")

import numpy as np
import tensorflow as tf
from tensorflow import keras
from tensorflow.keras import layers

MODEL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "models")
LATENT_DIM = 16
LEGITIMATE, ATTACKER, GENERATED = 0, 1, 2


def model_path(name):
    return os.path.join(MODEL_DIR, name + ".keras")


def save_model(model, name):
    os.makedirs(MODEL_DIR, exist_ok=True)
    model.save(model_path(name))


def load_model(name):
    return keras.models.load_model(model_path(name), compile=False)


# --------------------------------------------------------------- GAN 1: behaviour

def build_behaviour_generator(n_features):
    return keras.Sequential(
        [
            keras.Input((LATENT_DIM,)),
            layers.Dense(64),
            layers.LeakyReLU(0.2),
            layers.Dense(64),
            layers.LeakyReLU(0.2),
            layers.Dense(n_features, activation="sigmoid"),
        ],
        name="behaviour_generator",
    )


def build_behaviour_discriminator(n_features):
    """Returns (classifier, feature extractor) sharing the same weights."""
    inputs = keras.Input((n_features,))
    x = layers.Dense(64)(inputs)
    x = layers.LeakyReLU(0.2)(x)
    x = layers.Dropout(0.2)(x)
    x = layers.Dense(32)(x)
    hidden = layers.LeakyReLU(0.2)(x)
    logits = layers.Dense(3)(hidden)
    return (
        keras.Model(inputs, logits, name="behaviour_discriminator"),
        keras.Model(inputs, hidden, name="behaviour_features"),
    )


def train_behaviour_gan(x, y, epochs=30, batch_size=128, seed=42, log=print):
    keras.utils.set_random_seed(seed)
    generator = build_behaviour_generator(x.shape[1])
    discriminator, features = build_behaviour_discriminator(x.shape[1])
    d_optimizer = keras.optimizers.Adam(1e-3, beta_1=0.5)
    g_optimizer = keras.optimizers.Adam(1e-3, beta_1=0.5)
    cross_entropy = keras.losses.SparseCategoricalCrossentropy(from_logits=True)

    @tf.function
    def train_step(real, labels):
        n = tf.shape(real)[0]
        with tf.GradientTape() as tape:
            fake = generator(tf.random.normal((n, LATENT_DIM)), training=True)
            supervised = cross_entropy(labels, discriminator(real, training=True))
            unsupervised = cross_entropy(tf.fill((n,), GENERATED), discriminator(fake, training=True))
            d_loss = supervised + 0.5 * unsupervised
        grads = tape.gradient(d_loss, discriminator.trainable_variables)
        d_optimizer.apply_gradients(zip(grads, discriminator.trainable_variables))

        with tf.GradientTape() as tape:
            fake = generator(tf.random.normal((n, LATENT_DIM)), training=True)
            # feature matching: fake samples should look like real ones to the discriminator
            gap = tf.reduce_mean(features(real), axis=0) - tf.reduce_mean(features(fake), axis=0)
            g_loss = tf.reduce_mean(tf.square(gap))
        grads = tape.gradient(g_loss, generator.trainable_variables)
        g_optimizer.apply_gradients(zip(grads, generator.trainable_variables))
        return d_loss, g_loss

    data = (
        tf.data.Dataset.from_tensor_slices((x, y))
        .shuffle(len(x), seed=seed)
        .batch(batch_size, drop_remainder=True)
    )
    for epoch in range(1, epochs + 1):
        losses = [train_step(real, labels) for real, labels in data]
        if epoch == 1 or epoch % 10 == 0:
            d_loss, g_loss = np.mean(np.array(losses), axis=0)
            log(f"  epoch {epoch:3d}/{epochs}  discriminator loss {d_loss:.3f}  generator loss {g_loss:.4f}")
    return discriminator, generator


# ---------------------------------------------------------- GAN 2: e-commerce data

def build_data_generator(n_categories, n_numeric):
    noise = keras.Input((LATENT_DIM,))
    category = keras.Input((n_categories,))
    x = layers.Concatenate()([noise, category])
    for _ in range(3):
        x = layers.Dense(96)(x)
        x = layers.LeakyReLU(0.2)(x)
    out = layers.Dense(n_numeric, activation="sigmoid")(x)
    return keras.Model([noise, category], out, name="ecommerce_generator")


def build_data_discriminator(n_categories, n_numeric):
    row = keras.Input((n_numeric,))
    category = keras.Input((n_categories,))
    x = layers.Concatenate()([row, category])
    for _ in range(3):
        x = layers.Dense(96)(x)
        x = layers.LeakyReLU(0.2)(x)
    score = layers.Dense(1)(x)
    return keras.Model([row, category], score, name="ecommerce_discriminator")


def train_data_gan(rows, categories, n_categories, step_widths, epochs=200, batch_size=128,
                   seed=42, log=print):
    keras.utils.set_random_seed(seed)
    generator = build_data_generator(n_categories, rows.shape[1])
    discriminator = build_data_discriminator(n_categories, rows.shape[1])
    schedule = keras.optimizers.schedules.CosineDecay(5e-4, epochs * (len(rows) // batch_size), alpha=0.1)
    d_optimizer = keras.optimizers.Adam(schedule, beta_1=0.5, beta_2=0.9)
    g_optimizer = keras.optimizers.Adam(schedule, beta_1=0.5, beta_2=0.9)
    one_hot = np.eye(n_categories, dtype=np.float32)[categories]
    widths = tf.constant(step_widths, dtype=tf.float32)

    @tf.function
    def train_step(real, category):
        n = tf.shape(real)[0]
        real = real + (tf.random.uniform(tf.shape(real)) - 0.5) * widths
        # least-squares GAN loss: more stable than the original log loss
        with tf.GradientTape() as tape:
            fake = generator([tf.random.normal((n, LATENT_DIM)), category], training=True)
            real_score = discriminator([real, category], training=True)
            fake_score = discriminator([fake, category], training=True)
            d_loss = tf.reduce_mean(tf.square(real_score - 1)) + tf.reduce_mean(tf.square(fake_score))
        grads = tape.gradient(d_loss, discriminator.trainable_variables)
        d_optimizer.apply_gradients(zip(grads, discriminator.trainable_variables))

        with tf.GradientTape() as tape:
            fake = generator([tf.random.normal((n, LATENT_DIM)), category], training=True)
            g_loss = tf.reduce_mean(tf.square(discriminator([fake, category], training=True) - 1))
        grads = tape.gradient(g_loss, generator.trainable_variables)
        g_optimizer.apply_gradients(zip(grads, generator.trainable_variables))
        return d_loss, g_loss

    data = (
        tf.data.Dataset.from_tensor_slices((rows, one_hot))
        .shuffle(len(rows), seed=seed)
        .batch(batch_size, drop_remainder=True)
    )
    for epoch in range(1, epochs + 1):
        losses = [train_step(real, category) for real, category in data]
        if epoch == 1 or epoch % 40 == 0:
            d_loss, g_loss = np.mean(np.array(losses), axis=0)
            log(f"  epoch {epoch:3d}/{epochs}  discriminator loss {d_loss:.3f}  generator loss {g_loss:.3f}")
    return generator
